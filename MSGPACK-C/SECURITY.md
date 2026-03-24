# Security

This document describes the security posture of msgpack-c and how to use it safely with untrusted input.

## Threat model

- **Untrusted MessagePack bytes**: The decoder (`msgpack_read_object`) may receive bytes from the network or untrusted storage. Malicious or malformed input must not cause out-of-bounds read/write, integer overflow, excessive allocation, or use of invalid pointers.
- **Untrusted object trees**: The encoder (`msgpack_serialize`, `msgpack_pack_*`) may be given objects built from untrusted data. The library validates pointers and sizes to avoid undefined behavior.

## Protections implemented

### Decoder (`msgpack_reader.c`)

1. **Bounds checks (overflow-safe)**  
   - `msgpack_read_bytes` uses `len > reader->length || reader->position > reader->length - len` so that `position + len` is never computed when it could overflow, and reads never exceed the buffer.
   - A helper `msgpack_reader_require(reader, need)` ensures at least `need` bytes remain before any advance by a variable-length payload.

2. **Payload size validated before advance**  
   For every variable-length type, the decoder verifies that `reader->position + payload_size` does not exceed `reader->length` (via `msgpack_reader_require`) before advancing `position` or exposing pointers into the buffer. This prevents:
   - Out-of-bounds read when the caller uses decoded `str.ptr` / `bin.ptr` / `ext.ptr`.
   - Position advancing past the end and corrupting parser state.

   Applied to: fixstr, str8/16/32, bin8/16/32, fixext (1/2/4/8/16), ext8/16/32.

3. **Integer overflow in allocation sizes**  
   For array and map types, the allocation size is computed as `size * sizeof(msgpack_object)` or `size * sizeof(msgpack_object_kv)`. Before calling the allocator, the code checks that the multiplication did not overflow (e.g. `alloc_size / sizeof(...) != count`). Oversized or malicious size fields are rejected with an error instead of allocating a small buffer and writing past it.

### Encoder / buffer (`msgpack.c`)

4. **Integer overflow in buffer growth**  
   In `msgpack_buffer_append`, the required length `need = buf->length + len` is checked for overflow. When growing, `new_capacity` is computed and checked so that it does not wrap (e.g. `new_capacity < buf->capacity`). Allocation failures are reported with `-1`.

5. **NULL pointer checks**  
   - `msgpack_buffer_append`: returns `-1` if `len > 0` and `data` is NULL (avoids passing NULL to `memcpy`).
   - `msgpack_pack_str`, `msgpack_pack_bin`, `msgpack_pack_ext`: return `-1` if `len > 0` and the data pointer is NULL.
   - `msgpack_serialize` (object tree): returns `-1` for str/bin/ext when `size > 0` and the corresponding pointer is NULL.
   - `msgpack_serialize`: returns `-1` when array/map has `size > 0` but `ptr` is NULL (avoids NULL dereference in the serialize loop).

6. **Object free loop cap**  
   When freeing array/map elements, iteration is capped so a corrupted object cannot cause an unbounded loop. Use `msgpack_object_free` or `msgpack_object_free_ex` for the default cap (16M entries), or `msgpack_object_free_ex_with_limit(obj, alloc, max_loop)` to set your own limit; pass `0` for `max_loop` to use the default 16M.

7. **Optional decode limits**  
   - **Max depth** (decoder only): Call `msgpack_reader_set_limits(reader, max_depth, max_total_alloc)` with a non-zero `max_depth` (e.g. 64 or 256). Decoding fails with `-1` if nesting exceeds this, avoiding stack overflow from extremely deep input.
   - **Max total allocation**: Pass a non-zero `max_total_alloc` (in bytes). The decoder refuses further allocations once the running total for the current `msgpack_read_object` call would exceed this, limiting memory use from huge or many nested structures.

   Use both for untrusted input, e.g. `msgpack_reader_set_limits(&reader, 64, 4 * 1024 * 1024)` to cap depth at 64 and decoded allocations at 4 MiB.

## Other considerations (caller responsibility)

- **Encoder recursion**: The encoder (`msgpack_serialize`) recurses for nested arrays/maps. A very deep object tree can cause stack overflow. There is no encoder depth limit; keep object trees from untrusted sources to a reasonable depth or validate before serializing.
- **Decode error state**: If `msgpack_read_object` returns `-1`, the decoded `msgpack_object` may be partially filled and the reader’s position is undefined. Do not use the object; re-init the reader (or use a fresh reader) before retrying.
- **Double-free**: Do not call `msgpack_object_free` / `msgpack_object_free_ex` more than once on the same object. After freeing, do not use the object again.
- **Free only valid objects**: Only free objects that were returned by `msgpack_read_object` or that you built and know to be well-formed. Freeing a random or partially initialized struct can cause undefined behavior.
- **Decoded string/binary pointers**: Decoded `str.ptr`, `bin.ptr`, and `ext.ptr` point into the reader’s buffer. Keep that buffer valid (and unchanged) while using the object; otherwise you get use-after-free or data corruption.

## What is not guaranteed

- **Recursion depth (when limits not set)**: If you do not call `msgpack_reader_set_limits`, deeply nested arrays/maps can still cause stack overflow. Set `max_depth` for untrusted input.
- **Resource limits (when limits not set)**: Without `max_total_alloc`, the decoder does not cap total allocations; set it to bound memory use for untrusted input.
- **Allocator safety**: Custom allocators (`msgpack_allocator`) are used as provided. If an allocator is buggy or malicious, the library does not mitigate that.

## Reporting vulnerabilities

If you find a security issue, please report it privately (e.g. to the maintainers or via a private security advisory) rather than in a public issue. Include steps to reproduce and impact if possible.
