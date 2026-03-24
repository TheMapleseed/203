================================================================================
FIPS 203 ML-KEM-768 tunnel (``203``)
================================================================================

.. note::

   **GitHub Actions (CI):** If workflows show **failed** or the **badge** is red, check whether GitHub **never started the jobs** (annotations often cite **billing, failed payments, or spending limits**). That reflects **account billing**, not a broken test suite. **We are resolving this now.** Until runners run again, use the **Testing** section below on your machine.

.. image:: https://github.com/TheMapleseed/203/actions/workflows/ci.yml/badge.svg?branch=main
   :target: https://github.com/TheMapleseed/203/actions/workflows/ci.yml
   :alt: CI status

.. contents:: Table of contents
   :depth: 2

Overview
========

This repository implements a **post-quantum–ready encrypted tunnel** built around **ML-KEM-768** (Module-Lattice-Based Key-Encapsulation Mechanism, **FIPS 203**) and a custom **record layer** called **FIPS203TUNNEL-GCM** (SHAKE256 + SHA3-256, AEAD-style framing). It is aimed at developers who want:

* A **standalone TCP tunnel binary** (``fips203_tunnel``) with **bounded memory**, **epoch rekey**, and **cooperative shutdown** on POSIX; and/or
* **Embeddable native libraries** for **Node.js** (N-API) and **Python** (CPython C extension) that expose the same **KEM** and **frame seal/open** primitives without running a network server inside the bindings.

The project **vendors** the **PQClean** reference implementation of **ML-KEM-768** (``clean`` profile) plus shared Keccak/FIPS202 sources, so a normal checkout builds with **Make**, **npm**, or **pip** without fetching extra crypto trees at install time.

**What this is not:** a general-purpose VPN product, a formally verified protocol, or a substitute for a full security audit. Treat it as **experimental cryptography software**—review ``SECURITY.md`` and your deployment threat model before production use.

MessagePack inside ``fips203_tunnel`` (C only)
==============================================

The **in-tree** ``MSGPACK-C/`` library (``include/msgpack/``, ``src/msgpack.c``, ``src/msgpack_reader.c``) is linked **only** into the ``fips203_tunnel`` binary—not into the Node or Python wheels.

* **Send path:** each stdin line must be **7-bit ASCII** (no UTF-8 multibyte). Non-ASCII lines are ignored with a stderr hint. Valid lines are encoded as a **MessagePack string** object; those bytes are the **plaintext** passed to FIPS203TUNNEL-GCM **seal** and sent on the wire.

* **Receive path:** after **open**, the plaintext is treated as one MessagePack value and **decoded** to a short display line (client and server). Shutdown: type a line that packs to the MsgPack string ``"quit"`` (same as typing ``quit`` from ASCII).

The **Node** / **Python** packages expose only ML-KEM and tunnel **frame** seal/open—not MessagePack helpers.

What you get
============

.. list-table::
   :header-rows: 1
   :widths: 22 78

   * - Artifact
     - Description
   * - ``fips203_tunnel``
     - C binary: **PSK + ML-KEM-768 handshake**, **FIPS203TUNNEL-GCM** over one **full-duplex TCP** stream; stdin lines (**7-bit ASCII** only) are **MessagePack**-encoded into the plaintext buffer before seal; after open, MsgPack is **decoded** for display. Uses **MSGPACK-C/** C sources. **In-band rekey** with anti-rollback.
   * - ``fips203_native.node``
     - Node addon: **ML-KEM-768** helpers + **tunnel frame** seal/open + **session pack/unpack** (mutable ``Buffer`` session state). Built with **node-gyp** from repo root.
   * - ``fips203_tunnel_native`` (Python)
     - Same cryptographic surface as the Node addon; mutable ``bytearray`` session state and Python wrappers in ``python/fips203_tunnel_native/``.

Cryptographic stack (short)
===========================

* **KEM:** ML-KEM-768 (FIPS 203), via PQClean ``ml-kem-768/clean`` and a thin wrapper in ``src/mlkem.c``.
* **Handshake:** PSK-derived MAC over a transcript that includes KEM messages, role IDs, and session material (see ``src/tunnel_main.c``).
* **Record layer:** Per-frame **seal/open** with session **epoch**, **nonces**, and **tags**—shared between the tunnel binary and bindings through ``include/fips203_frame.h`` and ``src/fips203_frame.c``.

Build (C tunnel)
================

.. code-block:: bash

   make

* Output: ``fips203_tunnel`` (``-pthread``, C23 in the Makefile).
* Optional debug binary with rekey logging: ``make fips203_tunnel_debug``.

Run (tunnel binary)
====================

Set a **64-hex-character** PSK and **string labels** for client/server identity (see source for exact env names and limits):

.. code-block:: bash

   export TUNNEL_PSK_HEX=<64 hex chars>
   export TUNNEL_CLIENT_ID=<label>
   export TUNNEL_SERVER_ID=<label>
   ./fips203_tunnel server <port>
   ./fips203_tunnel client <ip> <port>

Architecture of ``fips203_tunnel``
===================================

The default build is **not** a single-threaded read/write loop. It is **always**:

* **One TCP connection**, full-duplex.
* **Bidirectional bounded plaintext queues** with **explicit heap caps** (environment variables; see below).
* **Background threads**

  * **Recv:** reads wire frames, decrypts under a **session mutex**, pushes plaintext to the RX queue (client: main prints; server: prints / control path).
  * **Encrypt:** pops plaintext from the TX queue, may **initiate rekey** on the client, encrypts and sends under the same mutex.
  * **Client only:** **stdin** thread feeds the TX queue so typing is not blocked on crypto or network.

There is **no** alternate “sync-only” tunnel binary—``src/tunnel_main.c`` is the only implementation.

**Rekey:** Client-driven **epoch** rotation with **pthread_cond_t** synchronization between TX and recv paths.

Shutdown and fault tolerance
=============================

**Tunnel binary**

After the **handshake completes**, **SIGINT** and **SIGTERM** are handled **cooperatively**: a **sigwait** thread (with signals **blocked** in workers) sets **shutdown**, **broadcasts** queue condition variables, and calls ``shutdown(2)`` on the TCP fd so blocked ``recv`` paths wake. Worker threads are **joined** before process exit. During **handshake only**, default signal behavior applies (e.g. Ctrl+C may abort abruptly). **SIGUSR2** is reserved to wake the sigwait thread on normal shutdown.

**Node / Python bindings**

Bindings expose **synchronous** seal/open (and KEM) APIs only—**no** in-process TCP server. **Restart** means **new process** or **re-import** / **reinstall**, not a daemon restart inside the library.

**pip / npm**

Failed ``pip install`` generally rolls back; failed ``npm install`` may leave a partial ``node_modules``—``rm -rf node_modules && npm install`` is the usual fix. Prefer a **venv** for Python. For releases, validate with ``python -m build`` / ``twine check`` and ``npm pack`` or ``npm publish --dry-run``.

Memory limits (plaintext queues)
=================================

Heap use is dominated by **ring buffers** (``plain_slot_t`` × depth per queue). Defaults keep use **bounded**:

.. list-table::
   :header-rows: 1
   :widths: 28 12 60

   * - Variable
     - Default
     - Meaning
   * - ``TUNNEL_MAX_QUEUE_MB``
     - ``32``
     - Max **mebibytes** reserved **per** plaintext queue (TX or RX).
   * - ``TUNNEL_MAX_QUEUE_BYTES``
     - *(unset)*
     - If set, overrides the MB cap with an exact **byte** budget per queue.
   * - ``TUNNEL_QUEUE_DEPTH``
     - ``64``
     - Desired slot count; **clamped** so ``depth × sizeof(slot)`` fits the per-queue cap and ≤ 4096.

Invalid combinations **fail at startup**. **``TUNNEL_REKEY_INTERVAL``** controls rekey cadence (see code / env parsing).

Testing
=======

Local checks mirror **GitHub Actions** (``.github/workflows/ci.yml``): **Ubuntu** and **macOS** run ``make``, a small **C frame smoke** binary, ``npm ci`` + ``npm test``, and ``pip install -e .`` + ``unittest``.

.. list-table::
   :header-rows: 1
   :widths: 38 62

   * - Command
     - What it checks
   * - ``make``
     - Builds ``fips203_tunnel`` (C23, pthread, PQClean clean ML-KEM-768).
   * - ``cc … test/tframe_smoke.c … && ./test/tframe_smoke``
     - Minimal **frame seal/open** round-trip (see comment in ``test/tframe_smoke.c``).
   * - ``npm ci && npm test``
     - Node **N-API** addon + ``js/test/node_addon_test.js``.
   * - ``pip install -e . && python -m unittest discover -s python/tests -v``
     - CPython extension + ``python/tests/``.

Convenience: ``make npm-test``, ``make pip-test`` (after ``npm install`` / ``pip install -e .``).

GitHub: CI and branch protection
=================================

* **Workflow:** ``CI`` runs on push and pull requests to ``main`` (see ``docs/CI.md``).
* **Required check:** Prefer requiring **`all checks passed`** (aggregate after the **matrix** jobs) so merges stay green.
* **Billing:** If Actions jobs show **“not started”** due to **billing or spending limits**, fix **Settings → Billing** (personal or organization). Until GitHub **starts** runners, no test **failure** is reported—jobs never run.

Repository layout
=================

.. list-table::
   :header-rows: 1
   :widths: 38 62

   * - Path
     - Role
   * - ``include/mlkem.h``, ``include/params.h``
     - Public ML-KEM-768 API.
   * - ``include/fips202.h``
     - SHAKE/SHA3 declarations for tunnel + ``mlkem.c``.
   * - ``include/fips203_frame.h``, ``src/fips203_frame.c``
     - Shared **FIPS203TUNNEL-GCM** frame seal/open + portable session pack (tunnel + Node addon + Python).
   * - ``include/fips203_msgpack.h``, ``src/fips203_msgpack.c``
     - **Tunnel only:** ASCII validation, MsgPack string pack, decode-to-line (plaintext before/after seal).
   * - ``MSGPACK-C/include/``, ``MSGPACK-C/src/msgpack.c``, ``MSGPACK-C/src/msgpack_reader.c``
     - Vendored **MessagePack C** codec (linked only into ``fips203_tunnel``).
   * - ``src/tunnel_main.c``
     - Tunnel protocol, queues, **pthread** workers, signal handling.
   * - ``src/mlkem.c``, ``src/randombytes.c``
     - KEM wrapper + OS RNG shim for PQClean.
   * - ``vendor/PQClean/common/``
     - Keccak / FIPS202 + ``randombytes.h`` + ``compat.h``.
   * - ``vendor/PQClean/crypto_kem/ml-kem-768/clean/``
     - ML-KEM-768 reference implementation.
   * - ``js/index.js``, ``js/index.d.ts``
     - Node **N-API** glue (loads ``build/Release/*.node`` from repo root).
   * - ``js/test/node_addon_test.js``
     - Addon smoke tests.
   * - ``pyproject.toml``, ``setup.py``, ``MANIFEST.in``
     - **pip / PyPI** packaging (CPython extension).
   * - ``src/python_binding.c``
     - Python C API module ``fips203_tunnel_native._fips203``.
   * - ``python/fips203_tunnel_native/``
     - Python package (re-exports native API).
   * - ``python/tests/``
     - ``unittest`` smoke tests.
   * - ``docs/CROSS_PLATFORM.md``
     - Notes on broader platform rollout (wheels, mobile, tooling).
   * - ``docs/CI.md``
     - How CI is wired and how to enable **branch protection**.

Node.js (native addon)
======================

From the repo root (needs **Node ≥ 18** and a C toolchain: **Xcode CLT** on macOS, **build-essential** on Linux, **Visual Studio Build Tools** on Windows):

.. code-block:: bash

   npm install
   npm test

Exposes (among other helpers):

* **ML-KEM-768:** ``mlkem768KeygenSync`` / ``mlkem768EncapsSync`` / ``mlkem768DecapsSync``.
* **Tunnel frames:** ``tunnelFrameSealSync`` / ``tunnelFrameOpenSync`` with mutable **Buffer** session state (**200 bytes**; see ``getTunnelFrameSizes().SESSION_STATE_BYTES``), plaintext up to **4096 bytes** per frame, wire layout matching ``fips203_tunnel``. ``tunnelSessionPackSync`` / ``tunnelSessionUnpackSync`` serialize the session (**216 bytes**, big-endian).

The **TCP tunnel** remains the ``fips203_tunnel`` binary; the addon is for **embedding crypto** in JS without the socket protocol.

``make npm-install`` / ``make npm-test`` mirror the same commands.

Python (pip / PyPI)
===================

Project name on PyPI: **``fips203-tunnel-native``**. Import package: **``fips203_tunnel_native``**.

.. code-block:: bash

   pip install -e .
   python -m unittest discover -s python/tests -v

Use a **``bytearray``** of length ``get_tunnel_frame_sizes()["SESSION_STATE_BYTES"]`` for mutable session state in ``tunnel_frame_seal`` / ``tunnel_frame_open``. ``setup.py`` uses **relative** paths only (sdists / editable installs).

``make pip-install`` / ``make pip-test`` use ``python3 -m pip`` / ``unittest``.

License
=======

See ``LICENSE``.
