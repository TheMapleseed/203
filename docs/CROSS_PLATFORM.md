# Cross-platform build, bindings, and acceleration

This project is a **C** implementation (ML-KEM-768 + FIPS203TUNNEL-GCM + TCP). Shipping it on **macOS, iOS, Windows, Linux** on **x86_64 and arm64**, with **Python** and **NPM (Node)**, means: **one portable C core** + **thin bindings** + **CI that builds native artifacts per OS/CPU**.

---

## 1. What “trimmed C core” you ship

| Layer | Notes |
|--------|--------|
| `src/mlkem.c` + PQClean ML-KEM-768 `clean/` | CPU-only; **no GPU** in-tree. |
| `vendor/PQClean/common/fips202.c` | Keccak / SHAKE / SHA3 on CPU. |
| `src/tunnel_main.c` | Monolithic today (binary + pthread). For libraries, split later into **`libfips203`** (session, encrypt/decrypt, framing) vs **CLI** (`main`). |

**Acceleration reality:** The hot work is **SHAKE**, **SHA3**, **ML-KEM** lattice ops. Industry practice is **optimized CPU** (e.g. **NEON** on arm64, AVX2 where available), **not** WebGPU, for KEM + these hashes in a security-sensitive tunnel.

- **WebGPU / “WebGPU2”** targets **GPU** compute (compute shaders). Mapping **ML-KEM + SHA3** to WGSL/shaders is a **large research + review** effort, not a packaging tweak, and is **not** a drop-in substitute for the current C path.
- **Mobile “acceleration”** that *is* reasonable: **ARM NEON** builds of the same algorithms, **static** linking, **fewer copies**, **fixed** queue sizes (already in-tree). Optional: link to **assembly** or **optimized** KEM builds when you vendor them.

So: plan for **CPU cross-compiles** first; treat **GPU** as a **separate** optional project (or use GPU only for **non-crypto** work in the same app).

---

## 2. Target matrix (what you build)

| OS      | x86_64 | arm64 | Typical artifact |
|---------|--------|-------|--------------------------------------------------------------|
|  Linux  |   ✓    |   ✓   |   `libfips203_tunnel.so` (manylinux wheels)                  |
|  macOS  |   ✓    |   ✓   |   `libfips203_tunnel.dylib` or **universal2**                |
| Windows |   ✓    |   ✓   |   `fips203_tunnel.dll`                                       |
|   iOS   |   —    |   ✓   |   **Static** `.a` / **xcframework** (no dynamic loading from 
                                untrusted paths on device)                                |

**iOS:** App Store rules + signing: ship a **static library** or **framework** inside your app; Python-on-iOS is uncommon (embedded interpreters like Pyto, or Kivy/BeeWare); **NPM** on mobile usually means **React Native / Capacitor** native modules that wrap the **same C library**.

---

## 3. Build system recommendation

1. **Single source of truth:** Move to **CMake** (or **Meson**) for the C library:
   - Defines `fips203_tunnel` **static** + **shared** targets.
   - Options: `BUILD_CLI=ON`, `BUILD_SHARED=ON`, `BUILD_TESTS=OFF`.
2. **Cross-compile toolchains:**
   - **Zig** (`zig cc`) or **LLVM** **clang** cross targets.
   - **dockcross** / **manylinux** for Linux wheels.
   - **Apple:** `xcodebuild` / `lipo` for `universal2` on macOS.
   - **Windows:** MSVC or **clang-cl**; **ARM64 Windows** as a separate job.
3. **CI:** **GitHub Actions** (or similar) matrix:
   - `ubuntu-latest` (x64 + qemu arm64 if needed), `windows-latest`, `macos-latest` (Intel + Apple Silicon runners), plus **iOS** `xcodebuild` on `macos-14+`.

---

## 4. Python bindings

**In this repo:** **`pyproject.toml`** + **`setup.py`** + **`src/python_binding.c`** build a CPython extension module **`fips203_tunnel_native._fips203`**, re-exported from **`python/fips203_tunnel_native/`** (same ML-KEM + tunnel frame API as **`js/`**). From the repo root: **`pip install -e .`** then **`python -m unittest discover -s python/tests -v`**.

|          Approach               | Pros | Cons |
|---------------------------------|------|------|
|  **CPython C API** (current) | Same C sources as Node; one extension per interpreter | Users need a C compiler unless you ship wheels |
|  **CFFI** / **ctypes** on built `.so`/`.dylib` | Fast to ship; no extra language | Manual ABI care |
|  **maturin** + **PyO3** (Rust shim calling C) | Great wheel story | Extra Rust layer |
|  **cibuildwheel** | Builds **manylinux**, **macOS**, **Windows** wheels automatically | Add CI matrix |

**Deliverable (future):** **`pip install fips203-tunnel-native`** with **prebuilt wheels** per `(platform, arch)`; **sdist** + source build works today for development.

---

## 5. NPM (Node) bindings

**In this repo:** `package.json` + `binding.gyp` + `src/node_binding.c` build **`fips203_native.node`** via **node-gyp** and **node-gyp-build**. Exports deterministic ML-KEM-768 (`mlkem768KeygenSync`, `mlkem768EncapsSync`, `mlkem768DecapsSync`, `getSizes`). Run **`npm install`** / **`npm test`** from the project root.

| Next step | Notes |
|-----------|--------|
| **prebuildify** + CI matrix | Ship prebuilt `.node` per OS/arch so users skip local compile. |
| **Tunnel session in N-API** | Refactor `tunnel_main.c` into a library, then add bindings (larger effort). |

| Approach | Pros | Cons |
|----------|------|------|
| **C N-API** (current) | No C++ in the binding; same C sources as `make` | One compile per machine until prebuilds exist |
| **napi-rs** (Rust) | Nice DX | Extra layer |
| **WebAssembly** (WASM) + **NAPI** glue | One binary for “wasm” tier | **Slower**; not a replacement for native mobile |

**Deliverable (future):** `npm install fips203-tunnel-native` with **prebuilds** for `darwin-x64`, `darwin-arm64`, `linux-x64`, `linux-arm64`, `win32-x64`, `win32-arm64`.

---

## 6. Where WebGPU fits (if at all)

| Use case | Fits? |
|----------|--------|
| **Same tunnel crypto on GPU** | **Not** recommended as a quick path; different threat model and review burden. |
| **Browser / WASM** client using **WebGPU** for **UI** or **non-crypto** GPU work | **Yes** — orthogonal to this C library. |
| **Metal** (iOS/macOS) or **Vulkan** for **other** processing | **Yes** — same: parallel to this repo. |
| **“WebGPU2”** | Not a stable standard name for this crypto stack; treat as **GPU API of choice** for **non-KEM** tasks only unless you invest in a dedicated crypto-on-GPU design review. |

---

## 7. Suggested order of work

1. **Refactor** C into **`libfips203_tunnel`** (C API: init session, seal/open frame, rekey hooks) + **CLI** binary.
2. Add **CMake** + **CI matrix** for **Linux/macOS/Windows** x64 + arm64.
3. **Python:** `maturin` or `cffi` + `cibuildwheel`.
4. **NPM:** N-API addon + **prebuildify** matrix matching Python.
5. **iOS:** **xcframework** + Swift/ObjC thin wrapper; **Android:** **JNI** `.so` if needed.
6. **Only after** CPU path is solid: evaluate **NEON** / **optimized** KEM (still CPU), **not** WebGPU, for this codebase.

---

## 8. This repository today

- **Trimmed** C tree + **Makefile** → single **`fips203_tunnel`** binary.
- **Node:** **`npm install`** / **`js/`** + N-API (`binding.gyp`).
- **Python:** **`pip install -e .`** / **`pyproject.toml`** + C extension (`setup.py`).
- **No** CMake, **no** prebuilt wheels/CI matrix for PyPI/npm yet, **no** iOS xcframework — those are **next steps** following the outline above.

If you want to proceed in-repo, the first concrete step is **extract `libfips203_tunnel` + CMake**; bindings and CI layers follow that ABI.
