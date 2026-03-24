# msgpack-c

A small, portable C library for **serializing and deserializing** [MessagePack](https://msgpack.org/) (binary JSON-like format).  
**Ours:** msgpack-c (this library and PyPI package). **Not** the Python/other “msgpack” package.  
**Repo:** [MSGPACK-C](https://github.com/TheMapleseed/MSGPACK-C) It supports the full MessagePack type set and can be used as a static library in your project.

## Features

- **Types supported:** nil, bool, integers (fixint, int8–64, uint8–64), float32/64, strings (fixstr, str8/16/32), binary (bin8/16/32), arrays (fixarray, array16/32), maps (fixmap, map16/32), extension types, and timestamps
- **Two usage styles:** high-level object tree + serialize/deserialize, or low-level `msgpack_pack_*` + buffer for streaming/custom encoding
- **C23**, single public header, no external dependencies
- **CMake** build; produces a static library plus optional example and test executables
- **Instancing and concurrency:** no global state; one instance = one buffer/serializer/reader; thread-safe when each thread uses its own instances; optional custom allocator for scaling (single binary)

## Instancing and concurrency

The library is built for **instancing** and **concurrent use** in a **single compiled binary**:

- **No global or static mutable state** — each `msgpack_buffer`, `msgpack_serializer`, and `msgpack_reader` holds its own state. Create one per thread or per operation.
- **Thread-safe** — use a separate buffer/serializer/reader per thread, or synchronize access to a shared instance. Encoding in one thread and decoding in another with separate instances is safe.
- **Optional allocator** — call `msgpack_buffer_init_ex`, `msgpack_serializer_init_ex`, or `msgpack_reader_init_ex` with a `msgpack_allocator` to plug thread-local or custom allocators and reduce contention on the system allocator under heavy concurrency.
- **Decoded objects** — when using a custom allocator with the reader, free the decoded tree with `msgpack_object_free_ex(obj, &your_allocator)` so the same allocator is used for deallocation.
- **Decode limits (untrusted input)** — call `msgpack_reader_set_limits(reader, max_depth, max_total_alloc)` to cap nesting depth and total allocation per decode; avoids stack overflow and unbounded memory use.

## Requirements

- CMake 3.16+
- C compiler with C23 support (e.g. GCC 12+, Clang 15+)

## Install from PyPI

The C library and 10-minute load-test tooling are distributed as a Python package so you can install the built artifacts and run the load test without cloning the repo:

```bash
pip install msgpack-c
```

After install:

- **C header and static library** are under the package; from Python: `from msgpack_c import get_include, get_lib` — use `get_include()` for `-I` and `get_lib()` for linking `libmsgpack.a`.
- **10-minute load test** (variable load and length): run `msgpack-c-loadtest --duration 600 --min-size 500 --max-size 500000`. Omit `--duration` for a short default run. We use the Python **msgpack** package only to verify msgpack-c (it generates payloads that msgpack-c round-trips; installed automatically with **msgpack-c**).

## Building from source

```bash
mkdir build && cd build
cmake ..
make
```

This builds:

- **`libmsgpack.a`** – static library
- **`msgpack_example`** – demo program
- **`msgpack_test`** / **`msgpack_test_comprehensive`** – legacy test programs
- **`msgpack_test_full`** – full end-to-end test framework (unit, round-trip, limits, security)

Run tests:

```bash
ctest
# or run the full suite (recommended)
./msgpack_test_full
./msgpack_test_full -v    # verbose (print each test name)
# or legacy
./msgpack_test
./msgpack_test_comprehensive
```

The full test framework (`tests/framework.c`, `tests/suite_*.c`, `tests/test_main.c`) runs unit tests (buffer, pack, serialize, reader), round-trip encode/decode, limit checks (max_depth, max_total_alloc, free limit), and security/malformed input cases. Add new tests by registering in the appropriate `suite_*_register()` and recompiling.

**Load and verification tests (Python):** We use the Python **msgpack** package only to verify msgpack-c: it generates payloads that msgpack-c (via `load_verify`) round-trips. Run:

```bash
make load_verify
pip install -r tests/requirements-loadtest.txt
python tests/load_test.py --build-dir build
```

This generates MessagePack payloads (via Python msgpack), runs each through msgpack-c (decode → re-encode → verify) with optional `--max-depth` and `--max-alloc`, and writes a log file (e.g. `load_test_YYYYMMDD_HHMMSS.log`). Use `--sizes 1000,10000,100000` and `--no-limits` to tune. For a **10-minute run with variable load and length**, use: `python tests/load_test.py --duration 600 --min-size 500 --max-size 500000`. When installed from PyPI, use the `msgpack-c-loadtest` command instead. See `python tests/load_test.py --help`.

## How to Use

### 1. Add to your project

- Add this repo as a submodule or copy the `include/` and `src/` trees into your project.
- In CMake, add the subdirectory and link:

  ```cmake
  add_subdirectory(path/to/MSGPACK-C)
  target_link_libraries(your_target msgpack)
  target_include_directories(your_target PRIVATE path/to/MSGPACK-C/include)
  ```

- In your C code, include the header:

  ```c
  #include "msgpack/msgpack.h"
  ```

### 2. High-level: object tree → bytes → object tree

Build a **`msgpack_object`** tree (maps, arrays, strings, numbers, etc.), then serialize it to bytes; or take bytes and read them back into a **`msgpack_object`** tree.

**Serializing (object → bytes):**

```c
msgpack_serializer serializer;
msgpack_serializer_init(&serializer, 1024);

msgpack_object obj = {0};
obj.type = MSGPACK_TYPE_MAP;
obj.as.map.size = 2;
obj.as.map.ptr = malloc(2 * sizeof(msgpack_object_kv));

// Key "name" -> value "Alice"
obj.as.map.ptr[0].key.type   = MSGPACK_TYPE_STR;
obj.as.map.ptr[0].key.as.str.ptr = "name";
obj.as.map.ptr[0].key.as.str.size = 4;
obj.as.map.ptr[0].value.type = MSGPACK_TYPE_STR;
obj.as.map.ptr[0].value.as.str.ptr = "Alice";
obj.as.map.ptr[0].value.as.str.size = 5;

// Key "age" -> value 30
obj.as.map.ptr[1].key.type   = MSGPACK_TYPE_STR;
obj.as.map.ptr[1].key.as.str.ptr = "age";
obj.as.map.ptr[1].key.as.str.size = 3;
obj.as.map.ptr[1].value.type = MSGPACK_TYPE_INT;
obj.as.map.ptr[1].value.as.i = 30;

int ret = msgpack_serialize(&serializer, &obj);
if (ret != 0) { /* error */ }

// Result: serializer.buffer.data, length serializer.buffer.length
uint8_t *bytes = serializer.buffer.data;
size_t   len   = serializer.buffer.length;

// ... send or store bytes ...

free(obj.as.map.ptr);
msgpack_serializer_free(&serializer);
```

**Deserializing (bytes → object):**

```c
msgpack_reader reader;
msgpack_reader_init(&reader, bytes, len);

msgpack_object out = {0};
int ret = msgpack_read_object(&reader, &out);
if (ret != 0) { /* error */ }

// Use out (e.g. out.type, out.as.map.size, out.as.map.ptr[i].key/value)
// When done, free nested arrays/maps:
msgpack_object_free(&out);
```

**Important:** For strings and binary, the decoded `msgpack_object` holds **pointers into the buffer** you passed to `msgpack_reader_init`. Keep that buffer valid while using the object, or copy the data.

### 3. Low-level: pack directly into a buffer

You can skip the object tree and encode values one-by-one with the `msgpack_pack_*` functions:

```c
msgpack_buffer buf;
msgpack_buffer_init(&buf, 256);

msgpack_pack_map(&buf, 2);                    // map of 2 pairs
msgpack_pack_str(&buf, "name", 4);           // key "name"
msgpack_pack_str(&buf, "Alice", 5);          // value "Alice"
msgpack_pack_str(&buf, "age", 3);           // key "age"
msgpack_pack_int(&buf, 30);                  // value 30

// Result in buf.data, length buf.length

msgpack_buffer_free(&buf);
```

Available pack functions include: `msgpack_pack_nil`, `msgpack_pack_bool`, `msgpack_pack_uint`, `msgpack_pack_int`, `msgpack_pack_float`, `msgpack_pack_str`, `msgpack_pack_bin`, `msgpack_pack_array`, `msgpack_pack_map`, `msgpack_pack_ext`, `msgpack_pack_timestamp`. See `include/msgpack/msgpack.h` for the full API.

### 4. Run the example

From the build directory:

```bash
./msgpack_example
```

This serializes a small map (name, age, active), deserializes it back, and prints the result.

## API overview

| Area | Functions |
|------|-----------|
| **Buffer** | `msgpack_buffer_init`, `msgpack_buffer_init_ex`, `msgpack_buffer_free`, `msgpack_buffer_append`, `msgpack_buffer_clear` |
| **Serializer** | `msgpack_serializer_init`, `msgpack_serializer_init_ex`, `msgpack_serializer_free`, `msgpack_serialize` |
| **Reader** | `msgpack_reader_init`, `msgpack_reader_init_ex`, `msgpack_reader_set_limits`, `msgpack_read_object`, `msgpack_object_free`, `msgpack_object_free_ex`, `msgpack_object_free_ex_with_limit` |
| **Packing** | `msgpack_pack_nil`, `msgpack_pack_bool`, `msgpack_pack_uint`, `msgpack_pack_int`, `msgpack_pack_float`, `msgpack_pack_str`, `msgpack_pack_bin`, `msgpack_pack_array`, `msgpack_pack_map`, `msgpack_pack_ext`, `msgpack_pack_timestamp` |
| **Allocator** | `msgpack_allocator` (optional: `alloc`, `free`, `realloc`, `ctx`) for `*_init_ex` and `msgpack_object_free_ex` |

Types and helpers (e.g. `msgpack_is_fixstr`, `msgpack_fixstr_size`) are defined in **`include/msgpack/msgpack.h`**.

## Repository and PyPI

- **GitHub:** Repo name **MSGPACK-C**; project/package name **msgpack-c** (ours). The repo includes the full C library, CMake/Makefile build, test framework, and the 10-minute load test (`tests/load_test.py`, `--duration 600`).
- **PyPI:** To publish the package (C build + load test) to PyPI:
  1. Build: `pip install build && python -m build`
  2. Upload: `pip install twine && twine upload dist/*`
  3. Requires a PyPI account and `~/.pypirc` or `TWINE_*` env vars.

## License

See the repository for license information.
