/*
 * FIPS203TUNNEL-GCM wire frames + portable session blob (crypto state only).
 * Shared by fips203_tunnel (TCP) and the Node native addon.
 */
#ifndef FIPS203_FRAME_H
#define FIPS203_FRAME_H

#include <stddef.h>
#include <stdint.h>

#define FIPS203_TUNNEL_TAG 16
#define FIPS203_TUNNEL_SESSION_ID_SIZE 16
#define FIPS203_TUNNEL_MAX_MSG 4096
#define FIPS203_TUNNEL_MAX_FRAMES 1000000ULL
#define FIPS203_TUNNEL_AAD_SIZE (4 + 8 + 4 + FIPS203_TUNNEL_SESSION_ID_SIZE)
#define FIPS203_TUNNEL_MAX_WIRE (32 + FIPS203_TUNNEL_MAX_MSG)
#define FIPS203_TUNNEL_TAG_INPUT_MAX (32 + FIPS203_TUNNEL_AAD_SIZE + FIPS203_TUNNEL_MAX_MSG)

/*
 * Mutable session state for frame seal/open (matches tunnel wire protocol).
 * Layout is stable for sizeof() == FIPS203_TUNNEL_SESSION_STATE_BYTES.
 */
typedef struct fips203_tunnel_session_core {
    uint8_t txe[32], txm[32], rxe[32], rxm[32], txb[12], rxb[12];
    uint64_t txs, rxs;
    uint8_t session_id[FIPS203_TUNNEL_SESSION_ID_SIZE];
    uint32_t epoch;
    uint32_t is_client; /* 0 = server role, 1 = client role (wire direction / rekey) */
    uint64_t rekey_interval;
} fips203_tunnel_session_core_t;

#define FIPS203_TUNNEL_SESSION_STATE_BYTES ((size_t)200)
#define FIPS203_TUNNEL_SESSION_PACKED_BYTES ((size_t)216)
/*
 * Packed blob prefix: bytes 0..7 are one big-endian uint64. Identifies format v1.
 * Compare with uint64 equality (unpack) or the two BE u32 halves below.
 */
#define FIPS203_TUNNEL_SESSION_PACK_HEADER_U64 UINT64_C(0x4632303353310001)
#define FIPS203_TUNNEL_SESSION_PACK_HEADER_U32_BE_0 UINT32_C(0x46323033)
#define FIPS203_TUNNEL_SESSION_PACK_HEADER_U32_BE_1 UINT32_C(0x53310001)

_Static_assert(sizeof(fips203_tunnel_session_core_t) == FIPS203_TUNNEL_SESSION_STATE_BYTES,
    "fips203_tunnel_session_core_t size drift");

/* Returns 0 on success, -1 on error (length/capacity/crypto). */
int fips203_frame_seal(fips203_tunnel_session_core_t *session, const uint8_t *plaintext,
    uint32_t plaintext_len, uint8_t *wire_out, size_t wire_cap, uint32_t *wire_len_out);

int fips203_frame_open(fips203_tunnel_session_core_t *session, const uint8_t *wire,
    uint32_t wire_len, uint8_t *plaintext_out, uint32_t *plaintext_len_out);

/* Portable big-endian packed session (for storage / IPC). */
int fips203_session_pack(const fips203_tunnel_session_core_t *session, uint8_t *out, size_t len);
int fips203_session_unpack(const uint8_t *in, size_t len, fips203_tunnel_session_core_t *session);

#endif
