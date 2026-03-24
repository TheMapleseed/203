#!/usr/bin/env python3
"""
Load and verification tests for msgpack-c (our C library).

We use the upstream Python 'msgpack' package only to verify msgpack-c: it generates
random MessagePack payloads that we feed to msgpack-c (via load_verify). msgpack-c
decode → re-encode → decode round-trip is the verification; Python msgpack is not
used to validate results, only to produce input for msgpack-c.

Usage:
  python load_test.py [--build-dir BUILD] [--log LOG] [--sizes 1000,10000,...]
  python load_test.py --duration 600 --min-size 500 --max-size 500000   # run 10 min, variable load/length
  Requires: build/load_verify (or path from --build-dir) and Python 'msgpack' (used only to verify msgpack-c).
"""

import argparse
import os
import random
import subprocess
import sys
import tempfile
import time
from datetime import datetime

try:
    import msgpack
except ImportError:
    print("load_test.py requires the 'msgpack' package (used only to verify msgpack-c): pip install msgpack", file=sys.stderr)
    sys.exit(2)


def _random_value(rng: random.Random, depth: int, size_budget: int):
    """Build one random value (non-ordered: mixed types, nesting)."""
    if size_budget <= 0 or depth > 10:
        return rng.randint(-100, 100)
    choice = rng.randint(0, 6)
    if choice == 0:
        return rng.randint(-(2**53), 2**53)
    if choice == 1:
        return rng.random()
    if choice == 2:
        n = min(size_budget, rng.randint(0, 300))
        return bytes(rng.getrandbits(8) for _ in range(n))
    if choice == 3:
        n = min(size_budget, rng.randint(0, 200))
        return "".join(chr(rng.randint(32, 126)) for _ in range(n))
    if choice == 4:
        n = rng.randint(0, min(12, size_budget // 50))
        return [_random_value(rng, depth + 1, size_budget // (n + 1)) for _ in range(n)]
    if choice == 5:
        n = rng.randint(0, min(8, size_budget // 80))
        return {
            f"k{rng.randint(0, 9999)}": _random_value(rng, depth + 1, size_budget // (n + 1))
            for _ in range(n)
        }
    return None


def generate_payload(target_size: int, seed: int) -> bytes:
    """Generate MessagePack bytes of roughly target_size with random structure (non-ordered)."""
    rng = random.Random(seed)
    for _ in range(20):
        root = _random_value(rng, 0, target_size)
        payload = msgpack.packb(root, use_bin_type=True)
        if len(payload) >= min(target_size, 500):
            return payload
    n = min(target_size, 500)
    return msgpack.packb({"r": bytes(rng.getrandbits(8) for _ in range(n))}, use_bin_type=True)


def run_load_verify(build_dir: str, payload_path: str, max_depth: int, max_alloc: int) -> tuple[int, str]:
    """Run load_verify binary. Returns (exit_code, stdout_line)."""
    exe = os.path.join(build_dir, "load_verify")
    if not os.path.isfile(exe):
        raise FileNotFoundError(f"load_verify not found at {exe}; build with: make load_verify")
    cmd = [exe, payload_path]
    if max_depth > 0:
        cmd.extend(["--max-depth", str(max_depth)])
    if max_alloc > 0:
        cmd.extend(["--max-alloc", str(max_alloc)])
    result = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=60,
    )
    line = (result.stdout + result.stderr).strip().split("\n")[0] if (result.stdout or result.stderr) else ""
    return result.returncode, line


def main() -> int:
    ap = argparse.ArgumentParser(description="Load and verification tests for msgpack-c")
    ap.add_argument("--build-dir", default="build", help="Directory containing load_verify binary")
    ap.add_argument("--log", default=None, help="Audit log file (default: load_test_YYYYMMDD_HHMMSS.log)")
    ap.add_argument("--sizes", default=None, help="Comma-separated payload sizes (bytes). Ignored if --duration set.")
    ap.add_argument("--duration", type=float, default=0, help="Run for this many seconds (e.g. 600 = 10 min). Variable load and length.")
    ap.add_argument("--min-size", type=int, default=1000, help="Min payload size (bytes). Used with --duration for variable length.")
    ap.add_argument("--max-size", type=int, default=500000, help="Max payload size (bytes). Used with --duration for variable length.")
    ap.add_argument("--no-limits", action="store_true", help="Only run without limits (faster)")
    args = ap.parse_args()

    log_path = args.log or f"load_test_{datetime.now().strftime('%Y%m%d_%H%M%S')}.log"
    run_id = datetime.now().isoformat()

    configs = [
        (0, 0, "no_limits"),
    ]
    if not args.no_limits:
        configs.extend([
            (8, 0, "max_depth_8"),
            (32, 2 * 1024 * 1024, "max_depth_32_max_alloc_2M"),
            (64, 10 * 1024 * 1024, "max_depth_64_max_alloc_10M"),
        ])

    duration_mode = args.duration > 0
    if duration_mode:
        min_sz = max(100, args.min_size)
        max_sz = max(min_sz, args.max_size)
        log_lines = [
            "# msgpack-c load and verification test log (duration mode)",
            f"# run_id={run_id}",
            f"# build_dir={args.build_dir}",
            f"# duration_seconds={args.duration}",
            f"# min_size={min_sz} max_size={max_sz} (variable length)",
            "# columns: size_bytes max_depth max_alloc config_name result time_ms status",
            "",
        ]
    else:
        sizes = [int(x.strip()) for x in (args.sizes or "1000,10000,50000,100000,500000").split(",") if x.strip()]
        if not sizes:
            sizes = [1000, 10000, 50000, 100000]
        log_lines = [
            "# msgpack-c load and verification test log",
            f"# run_id={run_id}",
            f"# build_dir={args.build_dir}",
            f"# sizes={sizes}",
            "# columns: size_bytes max_depth max_alloc config_name result time_ms status",
            "",
        ]

    failed = 0
    total_runs = 0
    rng = random.Random(int(time.time() * 1000))

    def do_run(size: int, max_depth: int, max_alloc: int, config_name: str) -> None:
        nonlocal failed, total_runs
        with tempfile.NamedTemporaryFile(suffix=".msgpack", delete=False) as f:
            payload = generate_payload(size, seed=rng.randint(0, 2**31 - 1))
            f.write(payload)
            payload_path = f.name
        try:
            total_runs += 1
            t0 = time.perf_counter()
            code, out_line = run_load_verify(args.build_dir, payload_path, max_depth, max_alloc)
            elapsed = (time.perf_counter() - t0) * 1000
            status = "ok" if code == 0 else "fail"
            if code != 0:
                failed += 1
            parts = out_line.split("\t") if out_line else []
            if len(parts) >= 5:
                log_lines.append(
                    f"{parts[0]}\t{parts[1]}\t{parts[2]}\t{config_name}\t{parts[3]}\t{parts[4]}\t{status}"
                )
            else:
                log_lines.append(
                    f"{len(payload)}\t{max_depth}\t{max_alloc}\t{config_name}\t{status}\t{elapsed:.0f}\t{status}"
                )
        finally:
            os.unlink(payload_path)

    if duration_mode:
        deadline = time.perf_counter() + args.duration
        run_index = 0
        while time.perf_counter() < deadline:
            size = rng.randint(min_sz, max_sz)
            max_depth, max_alloc, config_name = configs[rng.randint(0, len(configs) - 1)]
            do_run(size, max_depth, max_alloc, config_name)
            run_index += 1
            if run_index % 50 == 0:
                elapsed = args.duration - (deadline - time.perf_counter())
                print(f"  {elapsed:.1f}s / {args.duration}s — {total_runs} runs, {failed} failed")
    else:
        sizes = [int(x.strip()) for x in (args.sizes or "1000,10000,50000,100000,500000").split(",") if x.strip()]
        if not sizes:
            sizes = [1000, 10000, 50000, 100000]
        for size in sizes:
            with tempfile.NamedTemporaryFile(suffix=".msgpack", delete=False) as f:
                payload = generate_payload(size, seed=size)
                f.write(payload)
                payload_path = f.name
            try:
                for max_depth, max_alloc, config_name in configs:
                    total_runs += 1
                    t0 = time.perf_counter()
                    code, out_line = run_load_verify(args.build_dir, payload_path, max_depth, max_alloc)
                    elapsed = (time.perf_counter() - t0) * 1000
                    status = "ok" if code == 0 else "fail"
                    if code != 0:
                        failed += 1
                    parts = out_line.split("\t") if out_line else []
                    if len(parts) >= 5:
                        log_lines.append(
                            f"{parts[0]}\t{parts[1]}\t{parts[2]}\t{config_name}\t{parts[3]}\t{parts[4]}\t{status}"
                        )
                    else:
                        log_lines.append(
                            f"{len(payload)}\t{max_depth}\t{max_alloc}\t{config_name}\t{status}\t{elapsed:.0f}\t{status}"
                        )
            finally:
                os.unlink(payload_path)

    with open(log_path, "w") as f:
        f.write("\n".join(log_lines) + "\n")

    print(f"Log written to {log_path}")
    print(f"Total: {total_runs} runs, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
