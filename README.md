# FIPS 203 ML-KEM-768 tunnel

[![CI](https://github.com/TheMapleseed/203/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/TheMapleseed/203/actions/workflows/ci.yml)

## Tests

Local checks (same steps run in **GitHub Actions** on Ubuntu and macOS):

| Command | What it checks |
|--------|----------------|
| `make` | Builds **`fips203_tunnel`** (C23, pthread, PQClean clean ML-KEM-768). |
| `cc … test/tframe_smoke.c … && ./test/tframe_smoke` | Minimal **frame seal/open** round-trip (see comment in `test/tframe_smoke.c`). |
| `npm ci && npm test` | **Node N-API** addon build + `js/test/node_addon_test.js`. |
| `pip install -e . && python -m unittest discover -s python/tests -v` | **CPython** extension build + `python/tests/`. |

Convenience: `make npm-test`, `make pip-test` (after `npm install` / `pip install -e .`).

**GitHub:** CI runs on push/PR to `main`; enable **branch protection** + required check **`all checks passed`** so merges stay green. See **`docs/CI.md`**.

## Primary design (this **is** `fips203_tunnel`)

The **default** `make` output is **not** a single-threaded send/recv loop. It is **always**:

- **One TCP connection**, full-duplex.
- **Bidirectional bounded plaintext queues** with **explicit memory limits** (see below).
- **Background paths:**
  - **Decrypt:** a **recv thread** reads frames from the socket, decrypts under a session mutex, pushes plaintext to the RX queue (client: main prints; server: echo path).
  - **Encrypt:** a **TX thread** pops plaintext from the TX queue, runs `maybe_initiate_rekey` when needed, encrypts + sends under the same mutex.
  - **Client:** extra **stdin thread** feeds the TX queue so typing is not blocked on crypto/network.

There is **no** alternate “sync-only” tunnel binary—this architecture is the only implementation in `src/tunnel_main.c`.

Other pieces:

- **Handshake:** ML-KEM-768 (`src/mlkem.c` → PQClean `ml-kem-768/clean`)
- **Record layer:** FIPS203TUNNEL-GCM (SHAKE256 + SHA3-256 AEAD-style framing in `src/tunnel_main.c`)
- **Rekey:** client-driven epoch rotation; async wait coordinated with `pthread_cond_t` between TX and recv threads

## Build

```bash
make
```

Produces **`fips203_tunnel`** (linked with **`-pthread`**). Optional: `make fips203_tunnel_debug` (rekey lines on stderr).

## Run

```bash
export TUNNEL_PSK_HEX=<64 hex chars>
export TUNNEL_CLIENT_ID=<label>
export TUNNEL_SERVER_ID=<label>
./fips203_tunnel server <port>
./fips203_tunnel client <ip> <port>
```

## Shutdown and fault tolerance

**Tunnel binary (`fips203_tunnel`):** After the handshake completes, **SIGINT** and **SIGTERM** are handled cooperatively: a dedicated thread uses `sigwait` (signals are blocked in worker threads), sets the shutdown flag, broadcasts the plaintext queue condition variables, and calls `shutdown(2)` on the TCP socket so blocked `recv` paths wake. Worker threads are **joined** before exit. During **handshake only**, default signal behavior still applies (e.g. Ctrl+C can terminate the process abruptly). **SIGUSR2** is reserved internally to wake the signal thread on normal shutdown.

**Node / Python bindings:** The addon and C extension expose **synchronous** seal/open APIs only—there is **no** in-process TCP server or long-lived event loop. **“Restart”** means **re-import / new interpreter or Node process**, or reinstalling the package if the build was wrong—not a runtime restart inside the library.

**pip / npm installs:** A failed `pip install` / `npm install` typically does not leave a half-installed package in site-packages / `node_modules` (pip rolls back; npm may leave a partial tree—`rm -rf node_modules && npm install` is the usual recovery). Use a **venv** / clean tree for reproducible builds. For releases, validate with `python -m build` / `twine check` and `npm pack` (or `npm publish --dry-run`) in CI.

## Memory limits (plaintext queues)

Heap use is dominated by the ring buffers (`plain_slot_t` × depth per queue). Defaults keep this **bounded**:

| Variable | Default | Meaning |
|----------|---------|--------|
| `TUNNEL_MAX_QUEUE_MB` | `32` | Max **mebibytes** reserved **per** plaintext queue (TX or RX). |
| `TUNNEL_MAX_QUEUE_BYTES` | *(unset)* | Overrides `MB` if set: exact max **bytes** per queue. |
| `TUNNEL_QUEUE_DEPTH` | `64` | Desired slot count; **clamped** so `depth × sizeof(slot) ≤` per-queue cap and ≤ 4096. |

Invalid combinations (e.g. budget smaller than two slots) **fail at startup** with an error. `calloc` failure is reported as out-of-memory. Queues are **zeroed** on teardown.

Also: `TUNNEL_REKEY_INTERVAL` for rekey cadence.

## Layout

| Path | Role |
|------|------|
| `include/mlkem.h`, `include/params.h` | Public ML-KEM-768 API |
| `include/fips202.h` | SHAKE/SHA3 declarations used by tunnel + `mlkem.c` |
| `include/fips203_frame.h`, `src/fips203_frame.c` | Shared **FIPS203TUNNEL-GCM** frame seal/open + portable session pack (used by `tunnel_main.c` and the Node addon) |
| `src/tunnel_main.c` | Tunnel protocol, **queues, pthread workers** (default behavior) |
| `src/mlkem.c`, `src/randombytes.c` | KEM wrapper + OS RNG shim for PQClean |
| `vendor/PQClean/common/` | Keccak / FIPS202 + `randombytes.h` + `compat.h` |
| `vendor/PQClean/crypto_kem/ml-kem-768/clean/` | ML-KEM-768 reference implementation |
| `js/index.js`, `js/index.d.ts` | Node **N-API** glue (loads `build/Release/*.node` from repo root) |
| `js/test/node_addon_test.js` | Addon smoke tests (`npm test`) |
| `pyproject.toml`, `setup.py`, `MANIFEST.in` | **pip / PyPI** packaging (CPython extension) |
| `src/python_binding.c` | Python **C API** module (`fips203_tunnel_native._fips203`) |
| `python/fips203_tunnel_native/` | Python package (`__init__.py` re-exports native API) |
| `python/tests/` | `unittest` smoke tests (`pip-test` / `python -m unittest discover -s python/tests -v`) |

## Multi-platform, Python, NPM, mobile

The default build is a **single C binary** for development. A full **macOS / iOS / Windows / Linux (x86_64 + arm64)** rollout with **Python wheels** and **NPM native addons**, plus notes on **CPU vs GPU (WebGPU)**, is outlined in **`docs/CROSS_PLATFORM.md`**.

### NPM (ML-KEM-768 native addon)

From the repo root (needs **Node ≥ 18** and build tools: **Xcode CLT** on macOS, **build-essential** on Linux, **Visual Studio Build Tools** on Windows):

```bash
npm install
npm test
```

This builds **`fips203_native.node`** via **node-gyp** + **node-gyp-build** and exposes:

- **ML-KEM-768:** deterministic **`mlkem768KeygenSync` / `mlkem768EncapsSync` / `mlkem768DecapsSync`**
- **Tunnel frames (binary in/out):** **`tunnelFrameSealSync` / `tunnelFrameOpenSync`** — mutable **`Buffer`** session state (**200 bytes**, see **`getTunnelFrameSizes().SESSION_STATE_BYTES`**), arbitrary plaintext up to **4096 bytes** per frame, wire output for the same byte layout the **`fips203_tunnel`** binary uses on the TCP stream. **`tunnelSessionPackSync` / `tunnelSessionUnpackSync`** serialize the session (**216 bytes**, big-endian) for storage or IPC.

Session state must match a post-handshake tunnel session (or a test harness with symmetric tx/rx keys). Use **`getTunnelFrameSizes()`** for limits. The full TCP tunnel remains the **`fips203_tunnel`** binary; the addon is for embedding crypto in JS without going through sockets.

`make npm-install` / `make npm-test` run the same commands.

### pip / PyPI (CPython extension)

Same crypto surface as the Node addon, exposed as **`fips203_tunnel_native`** (import name uses underscores; PyPI **project name** is **`fips203-tunnel-native`**).

```bash
pip install -e .    # editable, from repo root (needs a C compiler)
# or: pip install fips203-tunnel-native   # after publishing to PyPI
python -m unittest discover -s python/tests -v
```

- **Mutable tunnel session** for `tunnel_frame_seal` / `tunnel_frame_open`: use **`bytearray`** of length `get_tunnel_frame_sizes()["SESSION_STATE_BYTES"]` (200 bytes), not `str`.
- **`setup.py`** uses **relative** paths only (required for sdists / editable installs).

`make pip-install` / `make pip-test` run the same commands (`python3 -m pip`).

## License

See `LICENSE`.
