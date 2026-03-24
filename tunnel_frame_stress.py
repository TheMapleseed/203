#!/usr/bin/env python3
"""
Stress harness matching the **fips203_tunnel** plaintext path (no TCP), using only
``tunnel_send_ascii_line`` / ``tunnel_recv_ascii_line`` (MsgPack string frames only):

  **ASCII** → MsgPack string → seal → open → MsgPack decode → **same ASCII** (spacing preserved).

Build the extension first::

  python3 -m pip install -e .

Each **frame** carries at most MAX_MSG bytes of **MsgPack-encoded** payload; large
totals are many frames (same constraint as the tunnel binary).
"""

from __future__ import annotations

import argparse
import hashlib
import os
import random
import sys
import time
from pathlib import Path
from typing import Callable


def _resolve_repo(explicit: str | None) -> Path:
    if explicit:
        return Path(explicit).expanduser().resolve()
    env = os.environ.get("FIPS203_REPO", "").strip()
    if env:
        return Path(env).expanduser().resolve()
    return Path(__file__).resolve().parent


def _prepend_native_search_path(repo: Path) -> None:
    repo = repo.resolve()
    candidates: list[Path] = []
    if (repo / "python" / "fips203_tunnel_native" / "__init__.py").is_file():
        candidates.append(repo / "python")
    build = repo / "build"
    if build.is_dir():
        for lib in sorted(build.glob("lib.*")):
            if (lib / "fips203_tunnel_native").is_dir():
                candidates.append(lib)
    if not candidates:
        candidates.append(repo / "python")
    for c in candidates:
        sys.path.insert(0, str(c))


def _import_ft():
    try:
        import fips203_tunnel_native as ft

        return ft
    except ImportError as e:
        print(
            "error: could not import fips203_tunnel_native (%s).\n"
            "Build the extension from the repo root, then retry:\n"
            "  python3 -m pip install -e .\n"
            "Or pass --repo /path/to/203 (or set FIPS203_REPO)." % (e,),
            file=sys.stderr,
        )
        sys.exit(2)


MAX_ASCII_PER_MESSAGE = 4091  # str32: 5 + n <= 4096 for one MsgPack string in one frame


def init_session(ft, rng: random.Random) -> bytearray:
    tf = ft.get_tunnel_frame_sizes()
    st = bytearray(tf["SESSION_STATE_BYTES"])
    st[0:32] = rng.randbytes(32)
    st[32:64] = rng.randbytes(32)
    st[64:96] = st[0:32]
    st[96:128] = st[32:64]
    st[128:140] = rng.randbytes(12)
    st[140:152] = st[128:140]
    return st


def refresh_session(ft, rng: random.Random) -> tuple[bytearray, int]:
    return init_session(ft, rng), 0


def random_ascii(rng: random.Random, n: int) -> bytes:
    if n <= 0:
        return b""
    return bytes(rng.randint(0, 127) for _ in range(n))


def msgpack_tunnel_roundtrip(ft, st: bytearray, ascii_line: bytes) -> int:
    """ASCII → MsgPack → seal → open → MsgPack decode (same as ``tunnel_send_ascii_line`` / ``tunnel_recv_ascii_line``)."""
    wire = ft.tunnel_send_ascii_line(st, ascii_line)
    out = ft.tunnel_recv_ascii_line(st, wire)
    if out != ascii_line:
        raise RuntimeError("ASCII mismatch after tunnel roundtrip (spacing must be preserved)")
    return len(wire)


def stream_logical_ascii(
    ft,
    st: bytearray,
    rng: random.Random,
    total_logical_bytes: int,
    stats: dict,
    frame_counter: list[int],
    refresh: Callable[[], None],
    max_frames_per_session: int,
    deadline: float | None,
) -> None:
    """Send total_logical_bytes of ASCII across many messages (each MsgPack + frame verified)."""
    sent = 0
    h = hashlib.sha256()
    while sent < total_logical_bytes:
        if deadline is not None and time.monotonic() >= deadline:
            break
        remain = total_logical_bytes - sent
        upper = min(MAX_ASCII_PER_MESSAGE, remain)
        if upper == 0:
            break
        chunk_len = remain if upper == 1 else rng.randint(1, upper)
        line = random_ascii(rng, chunk_len)
        h.update(line)
        wlen = msgpack_tunnel_roundtrip(ft, st, line)
        sent += len(line)
        stats["plain_bytes"] += len(line)
        stats["wire_bytes"] += wlen
        stats["frames"] += 1
        frame_counter[0] += 1
        if frame_counter[0] >= max_frames_per_session:
            refresh()
    stats["last_large_sha256"] = h.hexdigest()


def main() -> None:
    p = argparse.ArgumentParser(
        description="Stress: ASCII → MsgPack → tunnel frame seal/open → MsgPack decode (same as fips203_tunnel stdin path)."
    )
    p.add_argument("--repo", default=None, help="203 repo root (default: FIPS203_REPO or this file dir).")
    p.add_argument("--duration", type=float, default=900.0, help="Seconds (default: 900).")
    p.add_argument("--large-min", type=int, default=1 << 30, help="Min logical ASCII bytes per large burst.")
    p.add_argument("--large-max", type=int, default=2 << 30, help="Max logical ASCII bytes per large burst.")
    p.add_argument("--large-probability", type=float, default=0.12)
    p.add_argument("--seed", type=int, default=None)
    p.add_argument("--report-interval", type=float, default=30.0)
    p.add_argument("--max-frames-per-session", type=int, default=800_000)
    p.add_argument("--max-total-plain-bytes", type=int, default=0)
    args = p.parse_args()

    repo = _resolve_repo(args.repo)
    if not repo.is_dir():
        print("error: repo not found: %s" % repo, file=sys.stderr)
        sys.exit(2)
    _prepend_native_search_path(repo)
    print("using repo: %s" % repo, file=sys.stderr)

    ft = _import_ft()
    tf = ft.get_tunnel_frame_sizes()
    max_msg = int(tf["MAX_MSG"])

    if args.large_min > args.large_max:
        p.error("--large-min must be <= --large-max")
    if not (0.0 <= args.large_probability <= 1.0):
        p.error("--large-probability must be in [0, 1]")
    if args.max_frames_per_session > 900_000:
        print("warning: keep --max-frames-per-session below 1_000_000", file=sys.stderr)

    rng = random.Random(args.seed)
    st, _fc = refresh_session(ft, rng)
    frame_counter = [0]

    def do_refresh() -> None:
        nonlocal st
        st_new, _ = refresh_session(ft, rng)
        st[:] = st_new
        frame_counter[0] = 0

    stats: dict = {
        "plain_bytes": 0,
        "wire_bytes": 0,
        "frames": 0,
        "iterations": 0,
        "last_large_sha256": "",
    }

    deadline = time.monotonic() + args.duration
    t0 = time.monotonic()
    last_report = t0

    print(
        "tunnel_frame_stress: MsgPack+tunnel path; MAX_MSG=%d; duration=%.1fs; large bursts in [%d, %d] logical ASCII bytes"
        % (max_msg, args.duration, args.large_min, args.large_max),
        file=sys.stderr,
    )

    try:
        while time.monotonic() < deadline:
            if args.max_total_plain_bytes and stats["plain_bytes"] >= args.max_total_plain_bytes:
                break

            if rng.random() < args.large_probability:
                cap = args.max_total_plain_bytes
                remaining_budget = (cap - stats["plain_bytes"]) if cap else None
                lo, hi = args.large_min, args.large_max
                if remaining_budget is not None and remaining_budget <= 0:
                    break
                if remaining_budget is not None:
                    hi = min(hi, remaining_budget)
                    lo = min(lo, hi)
                if lo > hi:
                    break
                target = rng.randint(lo, hi)
                if remaining_budget is not None:
                    target = min(target, remaining_budget)
                stream_logical_ascii(
                    ft,
                    st,
                    rng,
                    target,
                    stats,
                    frame_counter,
                    do_refresh,
                    args.max_frames_per_session,
                    deadline,
                )
            else:
                n = rng.randint(0, MAX_ASCII_PER_MESSAGE)
                line = random_ascii(rng, n)
                wlen = msgpack_tunnel_roundtrip(ft, st, line)
                stats["plain_bytes"] += len(line)
                stats["wire_bytes"] += wlen
                stats["frames"] += 1
                frame_counter[0] += 1
                if frame_counter[0] >= args.max_frames_per_session:
                    do_refresh()

            stats["iterations"] += 1

            now = time.monotonic()
            if now - last_report >= args.report_interval:
                dt = now - t0
                mb_s = stats["plain_bytes"] / dt / (1024 * 1024) if dt > 0 else 0.0
                print(
                    "  t=%.0fs logical_ascii=%d MiB frames=%d %.2f MiB/s (ASCII bytes)"
                    % (now - t0, stats["plain_bytes"] // (1024 * 1024), stats["frames"], mb_s),
                    file=sys.stderr,
                )
                last_report = now

    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)

    t1 = time.monotonic()
    elapsed = t1 - t0
    mb_s = stats["plain_bytes"] / elapsed / (1024 * 1024) if elapsed > 0 else 0.0
    print(
        "done: elapsed=%.2fs logical_ascii_bytes=%d wire_bytes=%d frames=%d iterations=%d avg=%.2f MiB/s ASCII"
        % (
            elapsed,
            stats["plain_bytes"],
            stats["wire_bytes"],
            stats["frames"],
            stats["iterations"],
            mb_s,
        ),
        file=sys.stderr,
    )


if __name__ == "__main__":
    main()
