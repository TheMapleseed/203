/*
 * MessagePack pipeline for fips203_tunnel and language bindings (in-tree MSGPACK-C).
 * Application data path: 7-bit ASCII line → MsgPack string bytes → FIPS203TUNNEL-GCM seal.
 * Receive path: open → MsgPack bytes → same ASCII string bytes (spacing preserved).
 */
#ifndef FIPS203_MSGPACK_H
#define FIPS203_MSGPACK_H

#include <stddef.h>
#include <stdint.h>

/* Every byte must be <= 0x7F (7-bit ASCII; no UTF-8 multibyte). */
int fips203_msgpack_ascii_valid(const uint8_t *s, size_t len);

/* Pack ASCII as one MessagePack string object (fails if not ASCII). */
int fips203_msgpack_pack_line(const uint8_t *ascii, size_t len, uint8_t *out, size_t out_cap, size_t *out_len);

/* One MsgPack value → human-readable line (decryption/display side). */
int fips203_msgpack_format_decoded(const uint8_t *data, size_t len, char *buf, size_t bufsz);

/*
 * If data is exactly one MsgPack string (consuming all bytes), copy the string
 * bytes into buf, NUL-terminate at buf[*out_len], set *out_len to payload length.
 * Use this when the tunnel must show the same text as typed (no extra quotes).
 * Returns 0 on success, -1 if not a single string or payload too long for buf.
 */
int fips203_msgpack_decode_string_only(const uint8_t *data, size_t len, char *buf, size_t bufsz, size_t *out_len);

/* True if plaintext is MsgPack string "quit" (shutdown command). */
int fips203_payload_is_quit(const uint8_t *p, uint32_t n);

#endif
