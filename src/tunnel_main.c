/*
 * Production tunnel binary:
 * - ML-KEM-768 key agreement
 * - PSK-authenticated handshake via TUNNEL_PSK_HEX
 * - FIPS203TUNNEL-GCM packet protection:
 *   custom AEAD with GCM-like frame semantics (nonce/AAD/tag layout)
 * - In-band epoch rekey with anti-rollback
 * - Bidirectional bounded plaintext queues + dedicated recv/encrypt threads (single TCP stream)
 * - Application plaintext: 7-bit ASCII lines → MessagePack string bytes → seal; open → MsgPack decode
 *   for display (quit = MsgPack string "quit")
 * - Graceful stop: SIGINT/SIGTERM blocked in worker threads; dedicated sigwait thread sets
 *   shutdown, broadcasts queue condition variables, and shutdown(2) the TCP fd (USR2 wakes
 *   sigwait for clean join on normal exit)
 * - Queue memory: TUNNEL_MAX_QUEUE_MB (default 32 MiB per queue), TUNNEL_MAX_QUEUE_BYTES,
 *   TUNNEL_QUEUE_DEPTH (clamped); calloc overflow checks; slots zeroed on queue destroy
 *
 * Optional: build with -DTUNNEL_DEBUG for stderr rekey/epoch audit lines
 * (integration tests / ops). Default release builds omit this entirely.
 */
#include "../include/fips202.h"
#include "../include/fips203_frame.h"
#include "../include/fips203_msgpack.h"
#include "../include/mlkem.h"
#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#include <pthread.h>

#define TAG FIPS203_TUNNEL_TAG
#define MAX_MSG FIPS203_TUNNEL_MAX_MSG
#define MAX_FRAMES FIPS203_TUNNEL_MAX_FRAMES
#define REKEY_INTERVAL 100000ULL
#define ID_SIZE 32
#define SESSION_ID_SIZE FIPS203_TUNNEL_SESSION_ID_SIZE
#define REKEY_NONCE_SIZE 32
#define CTRL_MAGIC "RKY1"
#define CTRL_MAGIC_SIZE 4
#define CTRL_REQ 1
#define CTRL_ACK 2
#define CTRL_LEN (CTRL_MAGIC_SIZE + 1 + 4 + REKEY_NONCE_SIZE)
#define HS_TRANSCRIPT_BYTES (2 + ID_SIZE + ID_SIZE + 32 + 32 + SESSION_ID_SIZE + MLKEM768_EK_SIZE + MLKEM768_CT_SIZE)
#define MAC32_INPUT_MAX (32 + HS_TRANSCRIPT_BYTES)
#define AAD_SIZE FIPS203_TUNNEL_AAD_SIZE
#define TAG_INPUT_MAX (32 + AAD_SIZE + MAX_MSG)
#define MAX_WIRE FIPS203_TUNNEL_MAX_WIRE

typedef struct {
    fips203_tunnel_session_core_t crypto;
#ifdef TUNNEL_DEBUG
    uint64_t rekey_count;
#endif
    pthread_mutex_t session_mtx;
    pthread_cond_t rekey_cv;
    int rekey_waiting;
    uint32_t rekey_pending_epoch;
    uint8_t rekey_my_nonce[REKEY_NONCE_SIZE];
} S;

static int tune(int fd);
static int hs_server(int fd, S *s);
static int hs_client(int fd, S *s);

#ifdef TUNNEL_DEBUG
static void dbg_rekey(const char *role, const char *phase, uint32_t epoch, uint64_t count) {
    fprintf(stderr, "%s: rekey %s epoch=%u count=%llu\n", role, phase, (unsigned)epoch, (unsigned long long)count);
}
#else
#define dbg_rekey(role, phase, epoch, count) ((void)0)
#endif

static void z(void *p, size_t n) { volatile uint8_t *q = (volatile uint8_t *)p; while (p && n--) *q++ = 0; }
static int eq(const uint8_t *a, const uint8_t *b, size_t n) { uint8_t d = 0; for (size_t i = 0; i < n; i++) d |= a[i] ^ b[i]; return d == 0; }
static int rb(uint8_t *o, size_t n) { FILE *f = fopen("/dev/urandom", "rb"); if (!f) return -1; size_t r = fread(o, 1, n, f); fclose(f); return r == n ? 0 : -1; }
static int sa(int fd, const void *b, size_t n) { const uint8_t *p = (const uint8_t *)b; while (n) { ssize_t w = send(fd, p, n, 0); if (w < 0) { if (errno == EINTR) continue; return -1; } p += (size_t)w; n -= (size_t)w; } return 0; }
static int ra(int fd, void *b, size_t n) { uint8_t *p = (uint8_t *)b; while (n) { ssize_t r = recv(fd, p, n, 0); if (r <= 0) { if (r < 0 && errno == EINTR) continue; return -1; } p += (size_t)r; n -= (size_t)r; } return 0; }
static int nhex(char c) { if (c >= '0' && c <= '9') return c - '0'; if (c >= 'a' && c <= 'f') return c - 'a' + 10; if (c >= 'A' && c <= 'F') return c - 'A' + 10; return -1; }
static uint32_t u32(const uint8_t in[4]) { return ((uint32_t)in[0] << 24) | ((uint32_t)in[1] << 16) | ((uint32_t)in[2] << 8) | in[3]; }
static void b32(uint8_t out[4], uint32_t v) { out[0] = (uint8_t)(v >> 24); out[1] = (uint8_t)(v >> 16); out[2] = (uint8_t)(v >> 8); out[3] = (uint8_t)v; }
static int parse_port(const char *s, uint16_t *out) {
    char *end = NULL;
    errno = 0;
    unsigned long v = strtoul(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0' || v == 0 || v > 65535UL) return -1;
    *out = (uint16_t)v;
    return 0;
}

static uint64_t load_rekey_interval(void) {
    const char *v = getenv("TUNNEL_REKEY_INTERVAL");
    if (!v || *v == '\0') return REKEY_INTERVAL;
    char *end = NULL;
    errno = 0;
    unsigned long long n = strtoull(v, &end, 10);
    if (errno != 0 || end == v || *end != '\0' || n == 0ULL) return REKEY_INTERVAL;
    return (uint64_t)n;
}

static int load_psk(uint8_t p[32]) {
    const char *h = getenv("TUNNEL_PSK_HEX"); if (!h || strlen(h) != 64) return -1;
    for (size_t i = 0; i < 32; i++) { int hi = nhex(h[2 * i]), lo = nhex(h[2 * i + 1]); if (hi < 0 || lo < 0) return -1; p[i] = (uint8_t)((hi << 4) | lo); }
    return 0;
}

static int load_id_env(const char *name, uint8_t out[ID_SIZE]) {
    const char *v = getenv(name);
    if (!v) return -1;
    size_t n = strlen(v);
    if (n == 0 || n > ID_SIZE) return -1;
    memset(out, 0, ID_SIZE);
    memcpy(out, v, n);
    return 0;
}

/* Handshake transcript: role marker, ids, nonces, session_id, KEM material. */
static void handshake_transcript_build(uint8_t out[HS_TRANSCRIPT_BYTES], const uint8_t cid[ID_SIZE],
    const uint8_t sid_name[ID_SIZE], const uint8_t ns[32], const uint8_t nc[32],
    const uint8_t session_id[SESSION_ID_SIZE], const uint8_t *ek, const uint8_t *ct) {
    out[0] = 'C';
    out[1] = 'S';
    memcpy(out + 2, cid, ID_SIZE);
    memcpy(out + 2 + ID_SIZE, sid_name, ID_SIZE);
    memcpy(out + 2 + ID_SIZE + ID_SIZE, ns, 32);
    memcpy(out + 2 + ID_SIZE + ID_SIZE + 32, nc, 32);
    memcpy(out + 2 + ID_SIZE + ID_SIZE + 64, session_id, SESSION_ID_SIZE);
    memcpy(out + 2 + ID_SIZE + ID_SIZE + 64 + SESSION_ID_SIZE, ek, MLKEM768_EK_SIZE);
    memcpy(out + 2 + ID_SIZE + ID_SIZE + 64 + SESSION_ID_SIZE + MLKEM768_EK_SIZE, ct, MLKEM768_CT_SIZE);
}

static int mac32(uint8_t out[32], const uint8_t psk[32], const uint8_t *d, size_t n) {
    if (n > HS_TRANSCRIPT_BYTES) return -1;
    uint8_t tmp[MAC32_INPUT_MAX];
    memcpy(tmp, psk, 32);
    memcpy(tmp + 32, d, n);
    sha3_256(out, tmp, 32 + n);
    z(tmp, sizeof(tmp));
    return 0;
}

static void derive(S *s, const uint8_t ss[32], const uint8_t ns[32], const uint8_t nc[32], const uint8_t sid[SESSION_ID_SIZE], int init) {
    uint8_t in[128], out[152];
    fips203_tunnel_session_core_t *c = &s->crypto;
    memcpy(in, ss, 32); memcpy(in + 32, ns, 32); memcpy(in + 64, nc, 32); memcpy(in + 96, sid, SESSION_ID_SIZE); memcpy(in + 112, "FIPS203-TUNNEL-V3", 16);
    shake256(out, sizeof(out), in, sizeof(in));
    if (init) { memcpy(c->txe, out, 32); memcpy(c->txm, out + 32, 32); memcpy(c->rxe, out + 64, 32); memcpy(c->rxm, out + 96, 32); memcpy(c->txb, out + 128, 12); memcpy(c->rxb, out + 140, 12); }
    else { memcpy(c->rxe, out, 32); memcpy(c->rxm, out + 32, 32); memcpy(c->txe, out + 64, 32); memcpy(c->txm, out + 96, 32); memcpy(c->rxb, out + 128, 12); memcpy(c->txb, out + 140, 12); }
    memcpy(c->session_id, sid, SESSION_ID_SIZE);
    c->epoch = 0;
    c->txs = c->rxs = 0;
    z(in, sizeof(in)); z(out, sizeof(out));
}

static int is_control(const uint8_t *p, uint32_t n, uint8_t *type, uint32_t *epoch, uint8_t nonce[REKEY_NONCE_SIZE]) {
    if (n != CTRL_LEN) return 0;
    if (memcmp(p, CTRL_MAGIC, CTRL_MAGIC_SIZE) != 0) return 0;
    *type = p[CTRL_MAGIC_SIZE];
    *epoch = u32(p + CTRL_MAGIC_SIZE + 1);
    memcpy(nonce, p + CTRL_MAGIC_SIZE + 1 + 4, REKEY_NONCE_SIZE);
    return 1;
}

static void build_control(uint8_t out[CTRL_LEN], uint8_t type, uint32_t epoch, const uint8_t nonce[REKEY_NONCE_SIZE]) {
    memcpy(out, CTRL_MAGIC, CTRL_MAGIC_SIZE);
    out[CTRL_MAGIC_SIZE] = type;
    b32(out + CTRL_MAGIC_SIZE + 1, epoch);
    memcpy(out + CTRL_MAGIC_SIZE + 1 + 4, nonce, REKEY_NONCE_SIZE);
}

static void rekey_apply(S *s, uint32_t new_epoch, const uint8_t client_nonce[REKEY_NONCE_SIZE], const uint8_t server_nonce[REKEY_NONCE_SIZE]) {
    uint8_t c2s_e[32], c2s_m[32], s2c_e[32], s2c_m[32], c2s_b[12], s2c_b[12];
    uint8_t in[32 + 32 + 32 + 16 + 4 + REKEY_NONCE_SIZE + REKEY_NONCE_SIZE], out[152], eb[4];
    fips203_tunnel_session_core_t *c = &s->crypto;
    if (c->is_client) {
        memcpy(in, c->txe, 32); memcpy(in + 32, c->txm, 32); memcpy(in + 64, c->rxe, 32);
    } else {
        memcpy(in, c->rxe, 32); memcpy(in + 32, c->rxm, 32); memcpy(in + 64, c->txe, 32);
    }
    memcpy(in + 96, "FIPS203-REKEY-V1", 16);
    b32(eb, new_epoch);
    memcpy(in + 112, eb, 4);
    memcpy(in + 116, client_nonce, REKEY_NONCE_SIZE);
    memcpy(in + 148, server_nonce, REKEY_NONCE_SIZE);
    shake256(out, sizeof(out), in, sizeof(in));
    memcpy(c2s_e, out, 32); memcpy(c2s_m, out + 32, 32); memcpy(s2c_e, out + 64, 32); memcpy(s2c_m, out + 96, 32);
    memcpy(c2s_b, out + 128, 12); memcpy(s2c_b, out + 140, 12);
    if (c->is_client) {
        memcpy(c->txe, c2s_e, 32); memcpy(c->txm, c2s_m, 32); memcpy(c->rxe, s2c_e, 32); memcpy(c->rxm, s2c_m, 32);
        memcpy(c->txb, c2s_b, 12); memcpy(c->rxb, s2c_b, 12);
    } else {
        memcpy(c->rxe, c2s_e, 32); memcpy(c->rxm, c2s_m, 32); memcpy(c->txe, s2c_e, 32); memcpy(c->txm, s2c_m, 32);
        memcpy(c->rxb, c2s_b, 12); memcpy(c->txb, s2c_b, 12);
    }
    c->epoch = new_epoch;
    c->txs = c->rxs = 0;
#ifdef TUNNEL_DEBUG
    s->rekey_count++;
#endif
    z(c2s_e, sizeof(c2s_e)); z(c2s_m, sizeof(c2s_m)); z(s2c_e, sizeof(s2c_e)); z(s2c_m, sizeof(s2c_m));
    z(c2s_b, sizeof(c2s_b)); z(s2c_b, sizeof(s2c_b)); z(in, sizeof(in)); z(out, sizeof(out));
}

/* Read one complete frame from the wire into `wire` (max MAX_WIRE bytes). */
static int read_wire_frame(int fd, uint8_t *wire, size_t wire_max, uint32_t *wire_len_out) {
    uint8_t lb[4], sb[8], eb[4];
    if (ra(fd, lb, 4) != 0 || ra(fd, sb, 8) != 0 || ra(fd, eb, 4) != 0) return -1;
    uint32_t n = u32(lb);
    if (n > MAX_MSG) return -1;
    if (16 + n + TAG > wire_max) return -1;
    memcpy(wire, lb, 4);
    memcpy(wire + 4, sb, 8);
    memcpy(wire + 12, eb, 4);
    uint32_t off = 16;
    if (n && ra(fd, wire + off, n) != 0) return -1;
    off += n;
    if (ra(fd, wire + off, TAG) != 0) return -1;
    off += TAG;
    *wire_len_out = off;
    return 0;
}

static int decrypt_wireframe(S *s, const uint8_t *wire, uint32_t wire_len, uint8_t *p, uint32_t *n_out) {
    return fips203_frame_open(&s->crypto, wire, wire_len, p, n_out);
}

static int sf_impl(S *s, int fd, const uint8_t *p, uint32_t n) {
    uint8_t wire[MAX_WIRE];
    uint32_t wire_len = 0;
    if (fips203_frame_seal(&s->crypto, p, n, wire, sizeof(wire), &wire_len) != 0) return -1;
    return sa(fd, wire, wire_len) == 0 ? 0 : -1;
}

static int maybe_handle_control(S *s, int fd, const uint8_t *msg, uint32_t n) {
    uint8_t type = 0, peer_nonce[REKEY_NONCE_SIZE], my_nonce[REKEY_NONCE_SIZE], ack[CTRL_LEN];
    uint32_t want_epoch = 0;
    if (!is_control(msg, n, &type, &want_epoch, peer_nonce)) return 0;
    if (type == CTRL_ACK) return 0;
    if (type != CTRL_REQ) return -1;
    if (want_epoch != s->crypto.epoch + 1) return -1;
    if (rb(my_nonce, REKEY_NONCE_SIZE) != 0) return -1;
    build_control(ack, CTRL_ACK, want_epoch, my_nonce);
    if (sf_impl(s, fd, ack, CTRL_LEN) != 0) return -1;
    if (s->crypto.is_client) rekey_apply(s, want_epoch, my_nonce, peer_nonce);
    else rekey_apply(s, want_epoch, peer_nonce, my_nonce);
    dbg_rekey(s->crypto.is_client ? "client" : "server", "complete", want_epoch, s->rekey_count);
    z(peer_nonce, sizeof(peer_nonce)); z(my_nonce, sizeof(my_nonce)); z(ack, sizeof(ack));
    return 1;
}

typedef struct {
    uint32_t len;
    uint8_t buf[MAX_MSG];
} plain_slot_t;

typedef struct {
    pthread_mutex_t mu;
    pthread_cond_t not_empty;
    pthread_cond_t not_full;
    size_t cap;
    size_t count;
    size_t head;
    plain_slot_t *slots;
} plain_q_t;

typedef struct {
    S *s;
    int fd;
    volatile int shutdown;
    plain_q_t tx_q;
    plain_q_t rx_q;
} client_async_ctx_t;

typedef struct {
    S *s;
    int fd;
    volatile int shutdown;
    plain_q_t tx_q;
} server_async_ctx_t;

static int s_async_init(S *s) {
    pthread_mutexattr_t a;
    pthread_mutexattr_init(&a);
    pthread_mutexattr_settype(&a, PTHREAD_MUTEX_RECURSIVE);
    if (pthread_mutex_init(&s->session_mtx, &a) != 0) {
        pthread_mutexattr_destroy(&a);
        return -1;
    }
    pthread_mutexattr_destroy(&a);
    if (pthread_cond_init(&s->rekey_cv, NULL) != 0) {
        pthread_mutex_destroy(&s->session_mtx);
        return -1;
    }
    s->rekey_waiting = 0;
    s->rekey_pending_epoch = 0;
    return 0;
}

static void s_async_destroy(S *s) {
    pthread_cond_destroy(&s->rekey_cv);
    pthread_mutex_destroy(&s->session_mtx);
}

/* Per-queue ring buffer: one slot ~= sizeof(plain_slot_t) (plaintext + length). */
#define TUNNEL_QUEUE_DEPTH_DEFAULT 64u
#define TUNNEL_QUEUE_DEPTH_HARD_MAX 4096u
/* Default cap per queue (~32 MiB) so depth * slot_size stays bounded. */
#define TUNNEL_MAX_QUEUE_BYTES_DEFAULT ((size_t)32 * 1024u * 1024u)

static size_t plain_slot_bytes(void) { return sizeof(plain_slot_t); }

/*
 * Resolve effective queue depth from TUNNEL_QUEUE_DEPTH and memory knobs:
 *   TUNNEL_MAX_QUEUE_BYTES  — max bytes reserved per queue (ring buffer)
 *   TUNNEL_MAX_QUEUE_MB     — same, in mebibytes (ignored if BYTES set)
 * Fails if the budget cannot hold at least two slots.
 */
static int configure_queue_depth(size_t *depth_out, size_t *bytes_budget_out, int *clamped_out) {
    const size_t slot = plain_slot_bytes();
    if (slot < sizeof(uint32_t) + 1u) return -1;

    size_t want = TUNNEL_QUEUE_DEPTH_DEFAULT;
    const char *dv = getenv("TUNNEL_QUEUE_DEPTH");
    if (dv && *dv) {
        char *end = NULL;
        errno = 0;
        unsigned long d = strtoul(dv, &end, 10);
        if (errno == 0 && end != dv && *end == '\0' && d >= 2ul && d <= (unsigned long)TUNNEL_QUEUE_DEPTH_HARD_MAX) want = (size_t)d;
    }

    size_t max_bytes = TUNNEL_MAX_QUEUE_BYTES_DEFAULT;
    const char *be = getenv("TUNNEL_MAX_QUEUE_BYTES");
    const char *mb = getenv("TUNNEL_MAX_QUEUE_MB");
    if (be && *be) {
        char *end = NULL;
        errno = 0;
        unsigned long long v = strtoull(be, &end, 10);
        if (errno != 0 || end == be || *end != '\0' || v < (unsigned long long)(2 * slot) || v > (unsigned long long)SIZE_MAX) return -1;
        max_bytes = (size_t)v;
    } else if (mb && *mb) {
        char *end = NULL;
        errno = 0;
        unsigned long m = strtoul(mb, &end, 10);
        if (errno != 0 || end == mb || *end != '\0' || m == 0 || m > 1024ul) return -1;
        unsigned long long v = (unsigned long long)m * 1024ull * 1024ull;
        if (v < (unsigned long long)(2 * slot) || v > (unsigned long long)SIZE_MAX) return -1;
        max_bytes = (size_t)v;
    }

    size_t max_depth_mem = max_bytes / slot;
    if (max_depth_mem < 2) return -1;

    int clamped = 0;
    size_t eff = want;
    if (eff > max_depth_mem) {
        eff = max_depth_mem;
        clamped = 1;
    }
    if (eff > (size_t)TUNNEL_QUEUE_DEPTH_HARD_MAX) {
        eff = (size_t)TUNNEL_QUEUE_DEPTH_HARD_MAX;
        clamped = 1;
    }
    if (eff > SIZE_MAX / slot) return -1;
    *depth_out = eff;
    *bytes_budget_out = eff * slot;
    *clamped_out = clamped;
    return 0;
}

static int plain_q_init(plain_q_t *q, size_t cap) {
    if (cap < 2 || cap > TUNNEL_QUEUE_DEPTH_HARD_MAX) return -1;
    if (cap > SIZE_MAX / sizeof(plain_slot_t)) return -1;
    q->cap = cap;
    q->count = 0;
    q->head = 0;
    q->slots = (plain_slot_t *)calloc(cap, sizeof(plain_slot_t));
    if (!q->slots) return -1;
    if (pthread_mutex_init(&q->mu, NULL) != 0) {
        free(q->slots);
        q->slots = NULL;
        return -1;
    }
    if (pthread_cond_init(&q->not_empty, NULL) != 0) {
        pthread_mutex_destroy(&q->mu);
        free(q->slots);
        q->slots = NULL;
        return -1;
    }
    if (pthread_cond_init(&q->not_full, NULL) != 0) {
        pthread_cond_destroy(&q->not_empty);
        pthread_mutex_destroy(&q->mu);
        free(q->slots);
        q->slots = NULL;
        return -1;
    }
    return 0;
}

static void plain_q_destroy(plain_q_t *q) {
    if (!q->slots) return;
    for (size_t i = 0; i < q->cap; i++) z(&q->slots[i], sizeof(plain_slot_t));
    free(q->slots);
    q->slots = NULL;
    pthread_cond_destroy(&q->not_full);
    pthread_cond_destroy(&q->not_empty);
    pthread_mutex_destroy(&q->mu);
}

static int plain_q_push(volatile int *shutdown, plain_q_t *q, const uint8_t *data, uint32_t len) {
    if (len > MAX_MSG) return -1;
    pthread_mutex_lock(&q->mu);
    while (q->count == q->cap && !*shutdown) pthread_cond_wait(&q->not_full, &q->mu);
    if (*shutdown) {
        pthread_mutex_unlock(&q->mu);
        return -1;
    }
    size_t tail = (q->head + q->count) % q->cap;
    q->slots[tail].len = len;
    if (len) memcpy(q->slots[tail].buf, data, len);
    q->count++;
    pthread_cond_signal(&q->not_empty);
    pthread_mutex_unlock(&q->mu);
    return 0;
}

static int plain_q_pop(volatile int *shutdown, plain_q_t *q, uint8_t *out, uint32_t *len_out) {
    pthread_mutex_lock(&q->mu);
    while (q->count == 0 && !*shutdown) pthread_cond_wait(&q->not_empty, &q->mu);
    if (q->count == 0) {
        pthread_mutex_unlock(&q->mu);
        return -1;
    }
    uint32_t len = q->slots[q->head].len;
    if (len) memcpy(out, q->slots[q->head].buf, len);
    *len_out = len;
    q->head = (q->head + 1) % q->cap;
    q->count--;
    pthread_cond_signal(&q->not_full);
    pthread_mutex_unlock(&q->mu);
    return 0;
}

static int maybe_initiate_rekey(S *s, int fd) {
    uint8_t my_nonce[REKEY_NONCE_SIZE], req[CTRL_LEN];
    uint32_t next_epoch = s->crypto.epoch + 1;
    if (!s->crypto.is_client || s->crypto.txs < s->crypto.rekey_interval) return 0;
    if (rb(my_nonce, REKEY_NONCE_SIZE) != 0) return -1;
    build_control(req, CTRL_REQ, next_epoch, my_nonce);
    dbg_rekey("client", "req_sent", next_epoch, s->rekey_count);
    pthread_mutex_lock(&s->session_mtx);
    memcpy(s->rekey_my_nonce, my_nonce, REKEY_NONCE_SIZE);
    s->rekey_pending_epoch = next_epoch;
    s->rekey_waiting = 1;
    if (sf_impl(s, fd, req, CTRL_LEN) != 0) {
        s->rekey_waiting = 0;
        pthread_mutex_unlock(&s->session_mtx);
        z(my_nonce, sizeof(my_nonce));
        z(req, sizeof(req));
        return -1;
    }
    while (s->rekey_waiting) pthread_cond_wait(&s->rekey_cv, &s->session_mtx);
    pthread_mutex_unlock(&s->session_mtx);
    z(my_nonce, sizeof(my_nonce));
    z(req, sizeof(req));
    return 0;
}

static void *client_recv_thread(void *arg) {
    client_async_ctx_t *ctx = (client_async_ctx_t *)arg;
    uint8_t wire[MAX_WIRE];
    uint8_t plain[MAX_MSG];
    for (;;) {
        uint32_t wl = 0;
        if (read_wire_frame(ctx->fd, wire, sizeof(wire), &wl) != 0) {
            ctx->shutdown = 1;
            break;
        }
        pthread_mutex_lock(&ctx->s->session_mtx);
        uint32_t n = 0;
        if (decrypt_wireframe(ctx->s, wire, wl, plain, &n) != 0) {
            pthread_mutex_unlock(&ctx->s->session_mtx);
            ctx->shutdown = 1;
            break;
        }
        if (ctx->s->crypto.is_client && ctx->s->rekey_waiting) {
            uint8_t type = 0, nonce[REKEY_NONCE_SIZE];
            uint32_t epoch = 0;
            if (is_control(plain, n, &type, &epoch, nonce) && type == CTRL_ACK && epoch == ctx->s->rekey_pending_epoch) {
                rekey_apply(ctx->s, epoch, ctx->s->rekey_my_nonce, nonce);
                dbg_rekey("client", "complete", epoch, ctx->s->rekey_count);
                ctx->s->rekey_waiting = 0;
                pthread_cond_broadcast(&ctx->s->rekey_cv);
                pthread_mutex_unlock(&ctx->s->session_mtx);
                continue;
            }
            pthread_mutex_unlock(&ctx->s->session_mtx);
            continue;
        }
        int mh = maybe_handle_control(ctx->s, ctx->fd, plain, n);
        if (mh < 0) {
            pthread_mutex_unlock(&ctx->s->session_mtx);
            ctx->shutdown = 1;
            break;
        }
        if (mh > 0) {
            pthread_mutex_unlock(&ctx->s->session_mtx);
            continue;
        }
        uint8_t ct = 0, nonce2[REKEY_NONCE_SIZE];
        uint32_t ep2 = 0;
        if (is_control(plain, n, &ct, &ep2, nonce2)) {
            pthread_mutex_unlock(&ctx->s->session_mtx);
            continue;
        }
        pthread_mutex_unlock(&ctx->s->session_mtx);
        if (plain_q_push(&ctx->shutdown, &ctx->rx_q, plain, n) != 0) break;
    }
    pthread_cond_broadcast(&ctx->rx_q.not_empty);
    pthread_cond_broadcast(&ctx->tx_q.not_full);
    return NULL;
}

static void *client_tx_thread(void *arg) {
    client_async_ctx_t *ctx = (client_async_ctx_t *)arg;
    uint8_t buf[MAX_MSG];
    for (;;) {
        uint32_t n = 0;
        if (plain_q_pop(&ctx->shutdown, &ctx->tx_q, buf, &n) != 0) break;
        if (maybe_initiate_rekey(ctx->s, ctx->fd) != 0) {
            ctx->shutdown = 1;
            break;
        }
        pthread_mutex_lock(&ctx->s->session_mtx);
        int r = sf_impl(ctx->s, ctx->fd, buf, n);
        pthread_mutex_unlock(&ctx->s->session_mtx);
        if (r != 0) {
            ctx->shutdown = 1;
            break;
        }
        if (fips203_payload_is_quit(buf, n)) {
            ctx->shutdown = 1;
            break;
        }
    }
    pthread_cond_broadcast(&ctx->rx_q.not_empty);
    return NULL;
}

static void *client_stdin_thread(void *arg) {
    client_async_ctx_t *ctx = (client_async_ctx_t *)arg;
    char line[MAX_MSG];
    while (fgets(line, sizeof(line), stdin) != NULL) {
        size_t raw = strlen(line), n = (raw > 0 && line[raw - 1] == '\n') ? raw - 1 : raw;
        if (n > MAX_MSG) continue;
        uint8_t mp[MAX_MSG];
        size_t olen = 0;
        if (!fips203_msgpack_ascii_valid((uint8_t *)line, n)) {
            fprintf(stderr, "client: line is not 7-bit ASCII (ignored)\n");
            continue;
        }
        if (fips203_msgpack_pack_line((uint8_t *)line, n, mp, sizeof(mp), &olen) != 0) {
            fprintf(stderr, "client: MessagePack pack failed (ignored)\n");
            continue;
        }
        if (plain_q_push(&ctx->shutdown, &ctx->tx_q, mp, (uint32_t)olen) != 0) break;
    }
    ctx->shutdown = 1;
    pthread_cond_broadcast(&ctx->tx_q.not_empty);
    pthread_cond_broadcast(&ctx->tx_q.not_full);
    pthread_cond_broadcast(&ctx->rx_q.not_empty);
    return NULL;
}

static void *client_sigwait_thread(void *arg) {
    client_async_ctx_t *ctx = (client_async_ctx_t *)arg;
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, SIGINT);
    sigaddset(&set, SIGTERM);
    sigaddset(&set, SIGUSR2);
    for (;;) {
        int sig = 0;
        if (sigwait(&set, &sig) != 0) continue;
        if (sig == SIGUSR2) break;
        ctx->shutdown = 1;
        pthread_cond_broadcast(&ctx->tx_q.not_empty);
        pthread_cond_broadcast(&ctx->tx_q.not_full);
        pthread_cond_broadcast(&ctx->rx_q.not_empty);
        shutdown(ctx->fd, SHUT_RDWR);
    }
    return NULL;
}

static void *server_sigwait_thread(void *arg) {
    server_async_ctx_t *ctx = (server_async_ctx_t *)arg;
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, SIGINT);
    sigaddset(&set, SIGTERM);
    sigaddset(&set, SIGUSR2);
    for (;;) {
        int sig = 0;
        if (sigwait(&set, &sig) != 0) continue;
        if (sig == SIGUSR2) break;
        ctx->shutdown = 1;
        pthread_cond_broadcast(&ctx->tx_q.not_empty);
        pthread_cond_broadcast(&ctx->tx_q.not_full);
        shutdown(ctx->fd, SHUT_RDWR);
    }
    return NULL;
}

static int run_client(const char *host, uint16_t port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return 1;
    if (tune(fd) != 0) {
        close(fd);
        return 1;
    }
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    if (inet_pton(AF_INET, host, &a.sin_addr) != 1 || connect(fd, (struct sockaddr *)&a, sizeof(a)) != 0) {
        close(fd);
        return 1;
    }
    S s;
    memset(&s, 0, sizeof(s));
    s.crypto.is_client = 1;
    s.crypto.rekey_interval = load_rekey_interval();
    if (s_async_init(&s) != 0) {
        close(fd);
        return 1;
    }
    if (hs_client(fd, &s) != 0) {
        fprintf(stderr, "client: handshake failed (check TUNNEL_PSK_HEX)\n");
        s_async_destroy(&s);
        close(fd);
        return 1;
    }
    size_t qdepth = 0, qbytes = 0;
    int qclamped = 0;
    if (configure_queue_depth(&qdepth, &qbytes, &qclamped) != 0) {
        fprintf(stderr, "client: invalid queue memory limits (TUNNEL_MAX_QUEUE_BYTES / TUNNEL_MAX_QUEUE_MB / TUNNEL_QUEUE_DEPTH)\n");
        s_async_destroy(&s);
        close(fd);
        return 1;
    }
    if (qclamped) fprintf(stderr, "client: queue depth clamped to %zu (~%zu bytes per plaintext queue)\n", qdepth, qbytes);
    printf("client: handshake complete (queues depth=%zu, ~%zu KiB per plaintext queue)\n", qdepth, (qbytes + 1023) / 1024);
    client_async_ctx_t ctx;
    ctx.s = &s;
    ctx.fd = fd;
    ctx.shutdown = 0;
    fprintf(stderr, "client: plaintext = ASCII lines → MessagePack string → encrypt (stdin)\n");
    if (plain_q_init(&ctx.tx_q, qdepth) != 0) {
        fprintf(stderr, "client: out of memory for plaintext queue\n");
        s_async_destroy(&s);
        close(fd);
        return 1;
    }
    if (plain_q_init(&ctx.rx_q, qdepth) != 0) {
        fprintf(stderr, "client: out of memory for plaintext queue\n");
        plain_q_destroy(&ctx.tx_q);
        s_async_destroy(&s);
        close(fd);
        return 1;
    }
    sigset_t sigmask;
    sigemptyset(&sigmask);
    sigaddset(&sigmask, SIGINT);
    sigaddset(&sigmask, SIGTERM);
    sigaddset(&sigmask, SIGUSR2);
    if (pthread_sigmask(SIG_BLOCK, &sigmask, NULL) != 0) {
        fprintf(stderr, "client: pthread_sigmask failed\n");
        goto err_cli_threads;
    }
    pthread_t sig_tid;
    if (pthread_create(&sig_tid, NULL, client_sigwait_thread, &ctx) != 0) {
        fprintf(stderr, "client: could not start signal thread\n");
        goto err_cli_threads;
    }
    pthread_t t_in, t_tx, t_rx;
    if (pthread_create(&t_rx, NULL, client_recv_thread, &ctx) != 0) goto err_cli_after_sig;
    if (pthread_create(&t_tx, NULL, client_tx_thread, &ctx) != 0) {
        ctx.shutdown = 1;
        pthread_cond_broadcast(&ctx.tx_q.not_empty);
        pthread_cond_broadcast(&ctx.tx_q.not_full);
        pthread_join(t_rx, NULL);
        goto err_cli_after_sig;
    }
    if (pthread_create(&t_in, NULL, client_stdin_thread, &ctx) != 0) {
        ctx.shutdown = 1;
        pthread_cond_broadcast(&ctx.tx_q.not_empty);
        pthread_cond_broadcast(&ctx.tx_q.not_full);
        pthread_cond_broadcast(&ctx.rx_q.not_empty);
        pthread_join(t_tx, NULL);
        pthread_join(t_rx, NULL);
        goto err_cli_after_sig;
    }
    uint8_t rb[MAX_MSG + 1];
    while (!ctx.shutdown) {
        uint32_t rn = 0;
        if (plain_q_pop(&ctx.shutdown, &ctx.rx_q, rb, &rn) != 0) break;
        char dline[MAX_MSG * 4];
        size_t slen = 0;
        if (fips203_msgpack_decode_string_only(rb, rn, dline, sizeof(dline), &slen) == 0)
            printf("client rx: %.*s\n", (int)slen, dline);
        else if (fips203_msgpack_format_decoded(rb, rn, dline, sizeof(dline)) == 0)
            printf("client rx: %s\n", dline);
        else
            printf("client rx: (MessagePack decode error)\n");
    }
    ctx.shutdown = 1;
    pthread_cond_broadcast(&ctx.tx_q.not_empty);
    pthread_cond_broadcast(&ctx.tx_q.not_full);
    pthread_cond_broadcast(&ctx.rx_q.not_empty);
    pthread_join(t_in, NULL);
    pthread_join(t_tx, NULL);
    pthread_join(t_rx, NULL);
    pthread_kill(sig_tid, SIGUSR2);
    pthread_join(sig_tid, NULL);
    plain_q_destroy(&ctx.tx_q);
    plain_q_destroy(&ctx.rx_q);
    s_async_destroy(&s);
    z(&s, sizeof(s));
    close(fd);
    return 0;
err_cli_after_sig:
    ctx.shutdown = 1;
    pthread_cond_broadcast(&ctx.tx_q.not_empty);
    pthread_cond_broadcast(&ctx.tx_q.not_full);
    pthread_cond_broadcast(&ctx.rx_q.not_empty);
    pthread_kill(sig_tid, SIGUSR2);
    pthread_join(sig_tid, NULL);
    plain_q_destroy(&ctx.tx_q);
    plain_q_destroy(&ctx.rx_q);
    s_async_destroy(&s);
    close(fd);
    return 1;
err_cli_threads:
    plain_q_destroy(&ctx.tx_q);
    plain_q_destroy(&ctx.rx_q);
    s_async_destroy(&s);
    close(fd);
    return 1;
}

static void *server_recv_thread(void *arg) {
    server_async_ctx_t *ctx = (server_async_ctx_t *)arg;
    uint8_t wire[MAX_WIRE];
    uint8_t plain[MAX_MSG];
    for (;;) {
        uint32_t wl = 0;
        if (read_wire_frame(ctx->fd, wire, sizeof(wire), &wl) != 0) {
            ctx->shutdown = 1;
            break;
        }
        pthread_mutex_lock(&ctx->s->session_mtx);
        uint32_t n = 0;
        if (decrypt_wireframe(ctx->s, wire, wl, plain, &n) != 0) {
            pthread_mutex_unlock(&ctx->s->session_mtx);
            ctx->shutdown = 1;
            break;
        }
        int mh = maybe_handle_control(ctx->s, ctx->fd, plain, n);
        if (mh < 0) {
            pthread_mutex_unlock(&ctx->s->session_mtx);
            ctx->shutdown = 1;
            break;
        }
        if (mh > 0) {
            pthread_mutex_unlock(&ctx->s->session_mtx);
            continue;
        }
        pthread_mutex_unlock(&ctx->s->session_mtx);
        char dline[MAX_MSG * 4];
        size_t slen = 0;
        if (fips203_msgpack_decode_string_only(plain, n, dline, sizeof(dline), &slen) == 0)
            printf("server rx: %.*s\n", (int)slen, dline);
        else if (fips203_msgpack_format_decoded(plain, n, dline, sizeof(dline)) == 0)
            printf("server rx: %s\n", dline);
        else
            printf("server rx: (MessagePack decode error)\n");
        if (fips203_payload_is_quit(plain, n)) {
            ctx->shutdown = 1;
            break;
        }
        if (plain_q_push(&ctx->shutdown, &ctx->tx_q, plain, n) != 0) break;
    }
    pthread_cond_broadcast(&ctx->tx_q.not_empty);
    pthread_cond_broadcast(&ctx->tx_q.not_full);
    return NULL;
}

static void *server_tx_thread(void *arg) {
    server_async_ctx_t *ctx = (server_async_ctx_t *)arg;
    uint8_t buf[MAX_MSG];
    for (;;) {
        uint32_t n = 0;
        if (plain_q_pop(&ctx->shutdown, &ctx->tx_q, buf, &n) != 0) break;
        pthread_mutex_lock(&ctx->s->session_mtx);
        int r = sf_impl(ctx->s, ctx->fd, buf, n);
        pthread_mutex_unlock(&ctx->s->session_mtx);
        if (r != 0) {
            ctx->shutdown = 1;
            break;
        }
    }
    return NULL;
}

static int run_server(uint16_t port) {
    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (lfd < 0) return 1;
    int on = 1;
    if (setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on)) != 0 || tune(lfd) != 0) return 1;
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_ANY);
    a.sin_port = htons(port);
    if (bind(lfd, (struct sockaddr *)&a, sizeof(a)) != 0 || listen(lfd, 1) != 0) {
        close(lfd);
        return 1;
    }
    printf("server: listening on port %u\n", (unsigned)port);
    int cfd = accept(lfd, NULL, NULL);
    if (cfd < 0) {
        close(lfd);
        return 1;
    }
    close(lfd);
    S s;
    memset(&s, 0, sizeof(s));
    s.crypto.is_client = 0;
    s.crypto.rekey_interval = load_rekey_interval();
    if (s_async_init(&s) != 0) {
        close(cfd);
        return 1;
    }
    if (tune(cfd) != 0) {
        s_async_destroy(&s);
        close(cfd);
        return 1;
    }
    if (hs_server(cfd, &s) != 0) {
        fprintf(stderr, "server: handshake failed (check TUNNEL_PSK_HEX)\n");
        s_async_destroy(&s);
        close(cfd);
        return 1;
    }
    size_t qdepth = 0, qbytes = 0;
    int qclamped = 0;
    if (configure_queue_depth(&qdepth, &qbytes, &qclamped) != 0) {
        fprintf(stderr, "server: invalid queue memory limits (TUNNEL_MAX_QUEUE_BYTES / TUNNEL_MAX_QUEUE_MB / TUNNEL_QUEUE_DEPTH)\n");
        s_async_destroy(&s);
        close(cfd);
        return 1;
    }
    if (qclamped) fprintf(stderr, "server: queue depth clamped to %zu (~%zu bytes for plaintext queue)\n", qdepth, qbytes);
    printf("server: handshake complete (queue depth=%zu, ~%zu KiB plaintext buffer)\n", qdepth, (qbytes + 1023) / 1024);
    server_async_ctx_t ctx;
    ctx.s = &s;
    ctx.fd = cfd;
    ctx.shutdown = 0;
    fprintf(stderr, "server: decrypt → MessagePack decode → display (ASCII source lines on client)\n");
    if (plain_q_init(&ctx.tx_q, qdepth) != 0) {
        fprintf(stderr, "server: out of memory for plaintext queue\n");
        s_async_destroy(&s);
        close(cfd);
        return 1;
    }
    sigset_t sigmask;
    sigemptyset(&sigmask);
    sigaddset(&sigmask, SIGINT);
    sigaddset(&sigmask, SIGTERM);
    sigaddset(&sigmask, SIGUSR2);
    if (pthread_sigmask(SIG_BLOCK, &sigmask, NULL) != 0) {
        fprintf(stderr, "server: pthread_sigmask failed\n");
        goto err_srv_threads;
    }
    pthread_t sig_tid;
    if (pthread_create(&sig_tid, NULL, server_sigwait_thread, &ctx) != 0) {
        fprintf(stderr, "server: could not start signal thread\n");
        goto err_srv_threads;
    }
    pthread_t t_rx, t_tx;
    if (pthread_create(&t_rx, NULL, server_recv_thread, &ctx) != 0) goto err_srv_after_sig;
    if (pthread_create(&t_tx, NULL, server_tx_thread, &ctx) != 0) {
        ctx.shutdown = 1;
        pthread_cond_broadcast(&ctx.tx_q.not_empty);
        pthread_cond_broadcast(&ctx.tx_q.not_full);
        pthread_join(t_rx, NULL);
        goto err_srv_after_sig;
    }
    pthread_join(t_rx, NULL);
    pthread_join(t_tx, NULL);
    pthread_kill(sig_tid, SIGUSR2);
    pthread_join(sig_tid, NULL);
    plain_q_destroy(&ctx.tx_q);
    s_async_destroy(&s);
    z(&s, sizeof(s));
    close(cfd);
    return 0;
err_srv_after_sig:
    ctx.shutdown = 1;
    pthread_cond_broadcast(&ctx.tx_q.not_empty);
    pthread_cond_broadcast(&ctx.tx_q.not_full);
    pthread_kill(sig_tid, SIGUSR2);
    pthread_join(sig_tid, NULL);
    plain_q_destroy(&ctx.tx_q);
    s_async_destroy(&s);
    close(cfd);
    return 1;
err_srv_threads:
    plain_q_destroy(&ctx.tx_q);
    s_async_destroy(&s);
    close(cfd);
    return 1;
}

static int tune(int fd) { struct timeval tv = {10, 0}; return setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) == 0 && setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) == 0 ? 0 : -1; }

static int hs_server(int fd, S *s) {
    uint8_t psk[32], cid[ID_SIZE], sid_name[ID_SIZE], ns[32], nc[32], sid[SESSION_ID_SIZE], seed[32], ek[MLKEM768_EK_SIZE], dk[MLKEM768_DK_SIZE], c[MLKEM768_CT_SIZE], ss[32], ac[32], as[32], ex[32], in[HS_TRANSCRIPT_BYTES];
    int ok = -1;
    memset(psk, 0, sizeof(psk)); memset(cid, 0, sizeof(cid)); memset(sid_name, 0, sizeof(sid_name));
    memset(ns, 0, sizeof(ns)); memset(nc, 0, sizeof(nc)); memset(sid, 0, sizeof(sid)); memset(seed, 0, sizeof(seed));
    memset(ek, 0, sizeof(ek)); memset(dk, 0, sizeof(dk)); memset(c, 0, sizeof(c)); memset(ss, 0, sizeof(ss));
    memset(ac, 0, sizeof(ac)); memset(as, 0, sizeof(as)); memset(ex, 0, sizeof(ex)); memset(in, 0, sizeof(in));
    if (load_psk(psk) != 0 || load_id_env("TUNNEL_CLIENT_ID", cid) != 0 || load_id_env("TUNNEL_SERVER_ID", sid_name) != 0 || rb(seed, 32) != 0 || rb(ns, 32) != 0 || rb(sid, SESSION_ID_SIZE) != 0) goto cleanup;
    mlkem768_keygen(ek, dk, seed);
    if (sa(fd, ns, 32) != 0 || sa(fd, sid, SESSION_ID_SIZE) != 0 || sa(fd, ek, sizeof(ek)) != 0 || ra(fd, nc, 32) != 0 || ra(fd, c, sizeof(c)) != 0 || ra(fd, ac, 32) != 0) goto cleanup;
    mlkem768_decaps(ss, c, dk);
    handshake_transcript_build(in, cid, sid_name, ns, nc, sid, ek, c);
    if (mac32(ex, psk, in, sizeof(in)) != 0 || !eq(ex, ac, 32) || mac32(as, psk, ss, 32) != 0 || sa(fd, as, 32) != 0) goto cleanup;
    derive(s, ss, ns, nc, sid, 0);
    ok = 0;
cleanup:
    z(psk, sizeof(psk)); z(cid, sizeof(cid)); z(sid_name, sizeof(sid_name));
    z(ns, sizeof(ns)); z(nc, sizeof(nc)); z(sid, sizeof(sid)); z(seed, sizeof(seed));
    z(ek, sizeof(ek)); z(dk, sizeof(dk)); z(c, sizeof(c)); z(ss, sizeof(ss));
    z(ac, sizeof(ac)); z(as, sizeof(as)); z(ex, sizeof(ex)); z(in, sizeof(in));
    return ok;
}

static int hs_client(int fd, S *s) {
    uint8_t psk[32], cid[ID_SIZE], sid_name[ID_SIZE], ns[32], nc[32], sid[SESSION_ID_SIZE], m[32], ek[MLKEM768_EK_SIZE], c[MLKEM768_CT_SIZE], ss[32], ac[32], as[32], ex[32], in[HS_TRANSCRIPT_BYTES];
    int ok = -1;
    memset(psk, 0, sizeof(psk)); memset(cid, 0, sizeof(cid)); memset(sid_name, 0, sizeof(sid_name));
    memset(ns, 0, sizeof(ns)); memset(nc, 0, sizeof(nc)); memset(sid, 0, sizeof(sid)); memset(m, 0, sizeof(m));
    memset(ek, 0, sizeof(ek)); memset(c, 0, sizeof(c)); memset(ss, 0, sizeof(ss));
    memset(ac, 0, sizeof(ac)); memset(as, 0, sizeof(as)); memset(ex, 0, sizeof(ex)); memset(in, 0, sizeof(in));
    if (load_psk(psk) != 0 || load_id_env("TUNNEL_CLIENT_ID", cid) != 0 || load_id_env("TUNNEL_SERVER_ID", sid_name) != 0 || rb(nc, 32) != 0 || rb(m, 32) != 0 || ra(fd, ns, 32) != 0 || ra(fd, sid, SESSION_ID_SIZE) != 0 || ra(fd, ek, sizeof(ek)) != 0) goto cleanup;
    mlkem768_encaps(c, ss, ek, m);
    handshake_transcript_build(in, cid, sid_name, ns, nc, sid, ek, c);
    if (mac32(ac, psk, in, sizeof(in)) != 0 || sa(fd, nc, 32) != 0 || sa(fd, c, sizeof(c)) != 0 || sa(fd, ac, 32) != 0 || ra(fd, as, 32) != 0 || mac32(ex, psk, ss, 32) != 0 || !eq(ex, as, 32)) goto cleanup;
    derive(s, ss, ns, nc, sid, 1);
    ok = 0;
cleanup:
    z(psk, sizeof(psk)); z(cid, sizeof(cid)); z(sid_name, sizeof(sid_name));
    z(ns, sizeof(ns)); z(nc, sizeof(nc)); z(sid, sizeof(sid)); z(m, sizeof(m));
    z(ek, sizeof(ek)); z(c, sizeof(c)); z(ss, sizeof(ss));
    z(ac, sizeof(ac)); z(as, sizeof(as)); z(ex, sizeof(ex)); z(in, sizeof(in));
    return ok;
}

int main(int argc, char **argv) {
    uint16_t port = 0;
    if (argc < 3) {
        fprintf(stderr,
            "usage:\n  export TUNNEL_PSK_HEX=<64 hex chars>\n  export TUNNEL_CLIENT_ID=<peer label>\n  export TUNNEL_SERVER_ID=<peer label>\n  # optional memory: TUNNEL_QUEUE_DEPTH TUNNEL_MAX_QUEUE_MB TUNNEL_MAX_QUEUE_BYTES\n  %s server <port>\n  %s client <ip> <port>\n",
            argv[0], argv[0]);
        return 1;
    }
    if (strcmp(argv[1], "server") == 0) {
        if (parse_port(argv[2], &port) != 0) { fprintf(stderr, "invalid port: %s\n", argv[2]); return 1; }
        return run_server(port);
    }
    if (strcmp(argv[1], "client") == 0 && argc >= 4) {
        if (parse_port(argv[3], &port) != 0) { fprintf(stderr, "invalid port: %s\n", argv[3]); return 1; }
        return run_client(argv[2], port);
    }
    return 1;
}
