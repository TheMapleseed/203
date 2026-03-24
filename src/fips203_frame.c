/*
 * FIPS203TUNNEL-GCM frame seal/open (buffer I/O) + session pack/unpack.
 */
#include "../include/fips202.h"
#include "../include/fips203_frame.h"
#include <string.h>

#define TAG FIPS203_TUNNEL_TAG
#define MAX_MSG FIPS203_TUNNEL_MAX_MSG
#define SESSION_ID_SIZE FIPS203_TUNNEL_SESSION_ID_SIZE
#define AAD_SIZE FIPS203_TUNNEL_AAD_SIZE
#define MAX_FRAMES FIPS203_TUNNEL_MAX_FRAMES
#define TAG_INPUT_MAX FIPS203_TUNNEL_TAG_INPUT_MAX

static void z(void *p, size_t n) {
    volatile uint8_t *q = (volatile uint8_t *)p;
    while (p && n--) *q++ = 0;
}

static int eq(const uint8_t *a, const uint8_t *b, size_t n) {
    uint8_t d = 0;
    for (size_t i = 0; i < n; i++) d |= a[i] ^ b[i];
    return d == 0;
}

static void b64(uint8_t o[8], uint64_t v) {
    for (int i = 0; i < 8; i++) o[i] = (uint8_t)(v >> (56 - 8 * i));
}

static uint64_t u64(const uint8_t in[8]) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v = (v << 8) | in[i];
    return v;
}

static uint32_t u32(const uint8_t in[4]) {
    return ((uint32_t)in[0] << 24) | ((uint32_t)in[1] << 16) | ((uint32_t)in[2] << 8) | in[3];
}

static void b32(uint8_t out[4], uint32_t v) {
    out[0] = (uint8_t)(v >> 24);
    out[1] = (uint8_t)(v >> 16);
    out[2] = (uint8_t)(v >> 8);
    out[3] = (uint8_t)v;
}

static void nonce(uint8_t n[12], const uint8_t b[12], uint64_t s) {
    memcpy(n, b, 12);
    uint8_t x[8];
    b64(x, s);
    for (int i = 0; i < 8; i++) n[4 + i] ^= x[i];
}

static void ks(uint8_t *o, size_t n, const uint8_t k[32], const uint8_t no[12]) {
    uint8_t seed[44];
    memcpy(seed, k, 32);
    memcpy(seed + 32, no, 12);
    shake256(o, n, seed, sizeof(seed));
    z(seed, sizeof(seed));
}

static int tag(uint8_t t[32], const uint8_t mk[32], const uint8_t aad[AAD_SIZE], const uint8_t *c, uint32_t n) {
    if (n > MAX_MSG) return -1;
    uint8_t tmp[TAG_INPUT_MAX];
    memcpy(tmp, mk, 32);
    memcpy(tmp + 32, aad, AAD_SIZE);
    if (n) memcpy(tmp + 32 + AAD_SIZE, c, n);
    sha3_256(t, tmp, 32 + AAD_SIZE + n);
    z(tmp, sizeof(tmp));
    return 0;
}

static int fips203tunnel_gcm_encrypt(uint8_t *c, uint8_t t[TAG], const uint8_t ek[32], const uint8_t mk[32],
    const uint8_t no[12], const uint8_t aad[AAD_SIZE], const uint8_t *p, uint32_t n) {
    uint8_t full[32];
    if (n) {
        ks(c, n, ek, no);
        for (uint32_t i = 0; i < n; i++) c[i] ^= p[i];
    }
    if (tag(full, mk, aad, c, n) != 0) return -1;
    memcpy(t, full, TAG);
    z(full, sizeof(full));
    return 0;
}

static int fips203tunnel_gcm_decrypt(uint8_t *p, const uint8_t t[TAG], const uint8_t ek[32], const uint8_t mk[32],
    const uint8_t no[12], const uint8_t aad[AAD_SIZE], const uint8_t *c, uint32_t n) {
    uint8_t full[32];
    if (tag(full, mk, aad, c, n) != 0) return -1;
    if (!eq(full, t, TAG)) {
        z(full, sizeof(full));
        return -1;
    }
    z(full, sizeof(full));
    if (n) {
        ks(p, n, ek, no);
        for (uint32_t i = 0; i < n; i++) p[i] ^= c[i];
    }
    return 0;
}

int fips203_frame_open(fips203_tunnel_session_core_t *s, const uint8_t *wire, uint32_t wire_len,
    uint8_t *p, uint32_t *n_out) {
    if (s->rxs >= MAX_FRAMES) return -1;
    if (wire_len < 16 + TAG) return -1;
    const uint8_t *lb = wire;
    const uint8_t *sb = wire + 4;
    const uint8_t *eb = wire + 12;
    uint32_t n = u32(lb);
    uint64_t seq = u64(sb);
    uint32_t epoch = u32(eb);
    if (n > MAX_MSG || wire_len != 16 + n + TAG) return -1;
    if (seq != s->rxs || epoch != s->epoch) return -1;
    uint8_t aad[AAD_SIZE], no[12], tg[TAG];
    const uint8_t *c = wire + 16;
    memcpy(aad, lb, 4);
    memcpy(aad + 4, sb, 8);
    memcpy(aad + 12, eb, 4);
    memcpy(aad + 16, s->session_id, SESSION_ID_SIZE);
    nonce(no, s->rxb, seq);
    memcpy(tg, c + n, TAG);
    int rc = fips203tunnel_gcm_decrypt(p, tg, s->rxe, s->rxm, no, aad, c, n);
    if (rc != 0) {
        z(tg, sizeof(tg));
        return -1;
    }
    z(tg, sizeof(tg));
    *n_out = n;
    s->rxs++;
    return 0;
}

int fips203_frame_seal(fips203_tunnel_session_core_t *s, const uint8_t *p, uint32_t n, uint8_t *wire_out,
    size_t wire_cap, uint32_t *wire_len_out) {
    if (n > MAX_MSG || s->txs >= MAX_FRAMES) return -1;
    if (wire_cap < 16 + (size_t)n + TAG) return -1;
    uint8_t lb[4], sb[8], eb[4], aad[AAD_SIZE], no[12], tg[TAG];
    b32(lb, n);
    b64(sb, s->txs);
    b32(eb, s->epoch);
    memcpy(aad, lb, 4);
    memcpy(aad + 4, sb, 8);
    memcpy(aad + 12, eb, 4);
    memcpy(aad + 16, s->session_id, SESSION_ID_SIZE);
    nonce(no, s->txb, s->txs);
    uint8_t c[MAX_MSG];
    int rc = fips203tunnel_gcm_encrypt(c, tg, s->txe, s->txm, no, aad, p, n);
    if (rc != 0) {
        z(c, sizeof(c));
        z(tg, sizeof(tg));
        return -1;
    }
    memcpy(wire_out, lb, 4);
    memcpy(wire_out + 4, sb, 8);
    memcpy(wire_out + 12, eb, 4);
    if (n) memcpy(wire_out + 16, c, n);
    memcpy(wire_out + 16 + n, tg, TAG);
    s->txs++;
    *wire_len_out = (uint32_t)(16 + n + TAG);
    z(c, sizeof(c));
    z(tg, sizeof(tg));
    return 0;
}

static void be_store_u64(uint8_t o[8], uint64_t v) {
    for (int i = 0; i < 8; i++) o[7 - i] = (uint8_t)(v >> (8 * i));
}

static uint64_t be_load_u64(const uint8_t o[8]) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v = (v << 8) | o[i];
    return v;
}

static void be_store_u32(uint8_t o[4], uint32_t v) {
    o[0] = (uint8_t)(v >> 24);
    o[1] = (uint8_t)(v >> 16);
    o[2] = (uint8_t)(v >> 8);
    o[3] = (uint8_t)v;
}

static uint32_t be_load_u32(const uint8_t o[4]) {
    return ((uint32_t)o[0] << 24) | ((uint32_t)o[1] << 16) | ((uint32_t)o[2] << 8) | o[3];
}

int fips203_session_pack(const fips203_tunnel_session_core_t *s, uint8_t *out, size_t len) {
    if (len < FIPS203_TUNNEL_SESSION_PACKED_BYTES) return -1;
    be_store_u64(out, FIPS203_TUNNEL_SESSION_PACK_HEADER_U64);
    memcpy(out + 8, s->txe, 32);
    memcpy(out + 40, s->txm, 32);
    memcpy(out + 72, s->rxe, 32);
    memcpy(out + 104, s->rxm, 32);
    memcpy(out + 136, s->txb, 12);
    memcpy(out + 148, s->rxb, 12);
    be_store_u64(out + 160, s->txs);
    be_store_u64(out + 168, s->rxs);
    memcpy(out + 176, s->session_id, SESSION_ID_SIZE);
    be_store_u32(out + 192, s->epoch);
    be_store_u32(out + 196, s->is_client);
    be_store_u64(out + 200, s->rekey_interval);
    return 0;
}

int fips203_session_unpack(const uint8_t *in, size_t len, fips203_tunnel_session_core_t *s) {
    if (len < FIPS203_TUNNEL_SESSION_PACKED_BYTES) return -1;
    if (be_load_u64(in) != FIPS203_TUNNEL_SESSION_PACK_HEADER_U64) return -1;
    memcpy(s->txe, in + 8, 32);
    memcpy(s->txm, in + 40, 32);
    memcpy(s->rxe, in + 72, 32);
    memcpy(s->rxm, in + 104, 32);
    memcpy(s->txb, in + 136, 12);
    memcpy(s->rxb, in + 148, 12);
    s->txs = be_load_u64(in + 160);
    s->rxs = be_load_u64(in + 168);
    memcpy(s->session_id, in + 176, SESSION_ID_SIZE);
    s->epoch = be_load_u32(in + 192);
    s->is_client = be_load_u32(in + 196);
    s->rekey_interval = be_load_u64(in + 200);
    return 0;
}
