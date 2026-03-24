/*
 * N-API bindings for ML-KEM-768 (deterministic API; no OS RNG required).
 * FIPS203TUNNEL-GCM tunnel: MsgPack string frames only (shared with fips203_tunnel).
 * Used by the fips203-tunnel-native npm package.
 */
#include "../include/fips203_frame.h"
#include "../include/fips203_msgpack.h"
#include "../include/mlkem.h"
#include "../include/params.h"
#include <node_api.h>
#include <string.h>

static void set_error(napi_env env, const char *msg) { napi_throw_error(env, NULL, msg); }

static napi_value Mlkem768KeygenSync(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value argv[1];
    if (napi_get_cb_info(env, info, &argc, argv, NULL, NULL) != napi_ok) return NULL;
    if (argc < 1) {
        set_error(env, "expected (seed: Buffer 32 bytes)");
        return NULL;
    }

    bool is_buf = false;
    if (napi_is_buffer(env, argv[0], &is_buf) != napi_ok) return NULL;
    if (!is_buf) {
        set_error(env, "seed must be a Buffer");
        return NULL;
    }

    size_t seed_len = 0;
    uint8_t *seed_data = NULL;
    if (napi_get_buffer_info(env, argv[0], (void **)&seed_data, &seed_len) != napi_ok) return NULL;
    if (seed_len != MLKEM_SEED_SIZE) {
        set_error(env, "seed must be exactly 32 bytes");
        return NULL;
    }

    uint8_t ek[MLKEM768_EK_SIZE], dk[MLKEM768_DK_SIZE];
    mlkem768_keygen(ek, dk, seed_data);

    napi_value out, ek_val, dk_val;
    void *ek_copy = NULL, *dk_copy = NULL;
    if (napi_create_object(env, &out) != napi_ok) goto fail;
    if (napi_create_buffer_copy(env, MLKEM768_EK_SIZE, ek, &ek_copy, &ek_val) != napi_ok) goto fail;
    if (napi_create_buffer_copy(env, MLKEM768_DK_SIZE, dk, &dk_copy, &dk_val) != napi_ok) goto fail;
    memset(ek, 0, sizeof(ek));
    memset(dk, 0, sizeof(dk));
    if (napi_set_named_property(env, out, "ek", ek_val) != napi_ok) return NULL;
    if (napi_set_named_property(env, out, "dk", dk_val) != napi_ok) return NULL;
    return out;
fail:
    memset(ek, 0, sizeof(ek));
    memset(dk, 0, sizeof(dk));
    return NULL;
}

static napi_value Mlkem768EncapsSync(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2];
    if (napi_get_cb_info(env, info, &argc, argv, NULL, NULL) != napi_ok) return NULL;
    if (argc < 2) {
        set_error(env, "expected (ek: Buffer, m: Buffer 32 bytes)");
        return NULL;
    }

    bool b0 = false, b1 = false;
    if (napi_is_buffer(env, argv[0], &b0) != napi_ok || napi_is_buffer(env, argv[1], &b1) != napi_ok) return NULL;
    if (!b0 || !b1) {
        set_error(env, "ek and m must be Buffers");
        return NULL;
    }

    uint8_t *ek = NULL, *m = NULL;
    size_t ek_len = 0, m_len = 0;
    if (napi_get_buffer_info(env, argv[0], (void **)&ek, &ek_len) != napi_ok) return NULL;
    if (napi_get_buffer_info(env, argv[1], (void **)&m, &m_len) != napi_ok) return NULL;
    if (ek_len != MLKEM768_EK_SIZE || m_len != 32) {
        set_error(env, "ek must be 1184 bytes and m must be 32 bytes");
        return NULL;
    }

    uint8_t ct[MLKEM768_CT_SIZE], ss[MLKEM768_SS_SIZE];
    mlkem768_encaps(ct, ss, ek, m);

    napi_value out, ct_val, ss_val;
    void *ct_c = NULL, *ss_c = NULL;
    if (napi_create_object(env, &out) != napi_ok) goto fail;
    if (napi_create_buffer_copy(env, MLKEM768_CT_SIZE, ct, &ct_c, &ct_val) != napi_ok) goto fail;
    if (napi_create_buffer_copy(env, MLKEM768_SS_SIZE, ss, &ss_c, &ss_val) != napi_ok) goto fail;
    memset(ct, 0, sizeof(ct));
    memset(ss, 0, sizeof(ss));
    if (napi_set_named_property(env, out, "ct", ct_val) != napi_ok) return NULL;
    if (napi_set_named_property(env, out, "ss", ss_val) != napi_ok) return NULL;
    return out;
fail:
    memset(ct, 0, sizeof(ct));
    memset(ss, 0, sizeof(ss));
    return NULL;
}

static napi_value Mlkem768DecapsSync(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2];
    if (napi_get_cb_info(env, info, &argc, argv, NULL, NULL) != napi_ok) return NULL;
    if (argc < 2) {
        set_error(env, "expected (ct: Buffer, dk: Buffer)");
        return NULL;
    }

    bool b0 = false, b1 = false;
    if (napi_is_buffer(env, argv[0], &b0) != napi_ok || napi_is_buffer(env, argv[1], &b1) != napi_ok) return NULL;
    if (!b0 || !b1) {
        set_error(env, "ct and dk must be Buffers");
        return NULL;
    }

    uint8_t *ct = NULL, *dk = NULL;
    size_t ct_len = 0, dk_len = 0;
    if (napi_get_buffer_info(env, argv[0], (void **)&ct, &ct_len) != napi_ok) return NULL;
    if (napi_get_buffer_info(env, argv[1], (void **)&dk, &dk_len) != napi_ok) return NULL;
    if (ct_len != MLKEM768_CT_SIZE || dk_len != MLKEM768_DK_SIZE) {
        set_error(env, "ct must be 1088 bytes and dk must be 2400 bytes");
        return NULL;
    }

    uint8_t ss[MLKEM768_SS_SIZE];
    mlkem768_decaps(ss, ct, dk);

    napi_value out;
    void *ss_c = NULL;
    if (napi_create_buffer_copy(env, MLKEM768_SS_SIZE, ss, &ss_c, &out) != napi_ok) {
        memset(ss, 0, sizeof(ss));
        return NULL;
    }
    memset(ss, 0, sizeof(ss));
    return out;
}

static napi_value TunnelSendAsciiLineSync(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2];
    if (napi_get_cb_info(env, info, &argc, argv, NULL, NULL) != napi_ok) return NULL;
    if (argc < 2) {
        set_error(env, "expected (sessionState: Buffer, asciiLine: Buffer)");
        return NULL;
    }
    bool b0 = false, b1 = false;
    if (napi_is_buffer(env, argv[0], &b0) != napi_ok || napi_is_buffer(env, argv[1], &b1) != napi_ok) return NULL;
    if (!b0 || !b1) {
        set_error(env, "sessionState and asciiLine must be Buffers");
        return NULL;
    }
    uint8_t *st = NULL, *ascii = NULL;
    size_t st_len = 0, ascii_len = 0;
    if (napi_get_buffer_info(env, argv[0], (void **)&st, &st_len) != napi_ok) return NULL;
    if (napi_get_buffer_info(env, argv[1], (void **)&ascii, &ascii_len) != napi_ok) return NULL;
    if (st_len != FIPS203_TUNNEL_SESSION_STATE_BYTES) {
        set_error(env, "sessionState must be exactly 200 bytes");
        return NULL;
    }
    uint8_t mp[FIPS203_TUNNEL_MAX_MSG + 64];
    size_t mp_len = 0;
    if (fips203_msgpack_pack_line(ascii, ascii_len, mp, sizeof(mp), &mp_len) != 0) {
        set_error(env, "tunnelSendAsciiLineSync: not valid 7-bit ASCII or pack failed");
        memset(mp, 0, sizeof(mp));
        return NULL;
    }
    if (mp_len > (size_t)FIPS203_TUNNEL_MAX_MSG) {
        set_error(env, "tunnelSendAsciiLineSync: MsgPack payload exceeds MAX_MSG");
        memset(mp, 0, sizeof(mp));
        return NULL;
    }
    fips203_tunnel_session_core_t session;
    memcpy(&session, st, sizeof(session));
    uint8_t stack_wire[FIPS203_TUNNEL_MAX_WIRE];
    uint32_t wire_len = 0;
    if (fips203_frame_seal(&session, mp, (uint32_t)mp_len, stack_wire, sizeof(stack_wire), &wire_len) != 0) {
        set_error(env, "tunnelSendAsciiLineSync: seal failed");
        memset(&session, 0, sizeof(session));
        memset(mp, 0, sizeof(mp));
        return NULL;
    }
    memcpy(st, &session, sizeof(session));
    memset(&session, 0, sizeof(session));
    memset(mp, 0, sizeof(mp));
    napi_value out;
    void *cpy = NULL;
    if (napi_create_buffer_copy(env, wire_len, stack_wire, &cpy, &out) != napi_ok) return NULL;
    (void)cpy;
    return out;
}

static napi_value TunnelRecvAsciiLineSync(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2];
    if (napi_get_cb_info(env, info, &argc, argv, NULL, NULL) != napi_ok) return NULL;
    if (argc < 2) {
        set_error(env, "expected (sessionState: Buffer, wire: Buffer)");
        return NULL;
    }
    bool b0 = false, b1 = false;
    if (napi_is_buffer(env, argv[0], &b0) != napi_ok || napi_is_buffer(env, argv[1], &b1) != napi_ok) return NULL;
    if (!b0 || !b1) {
        set_error(env, "sessionState and wire must be Buffers");
        return NULL;
    }
    uint8_t *st = NULL, *wire = NULL;
    size_t st_len = 0, wire_len = 0;
    if (napi_get_buffer_info(env, argv[0], (void **)&st, &st_len) != napi_ok) return NULL;
    if (napi_get_buffer_info(env, argv[1], (void **)&wire, &wire_len) != napi_ok) return NULL;
    if (st_len != FIPS203_TUNNEL_SESSION_STATE_BYTES) {
        set_error(env, "sessionState must be exactly 200 bytes");
        return NULL;
    }
    if (wire_len > FIPS203_TUNNEL_MAX_WIRE) {
        set_error(env, "wire frame too large");
        return NULL;
    }
    fips203_tunnel_session_core_t session;
    memcpy(&session, st, sizeof(session));
    uint8_t plain[FIPS203_TUNNEL_MAX_MSG];
    uint32_t n_out = 0;
    if (fips203_frame_open(&session, wire, (uint32_t)wire_len, plain, &n_out) != 0) {
        set_error(env, "tunnelRecvAsciiLineSync: open failed");
        memset(&session, 0, sizeof(session));
        return NULL;
    }
    memcpy(st, &session, sizeof(session));
    memset(&session, 0, sizeof(session));
    char dec[FIPS203_TUNNEL_MAX_MSG + 1];
    size_t dec_len = 0;
    if (fips203_msgpack_decode_string_only(plain, n_out, dec, sizeof(dec), &dec_len) != 0) {
        memset(plain, 0, sizeof(plain));
        set_error(env, "tunnelRecvAsciiLineSync: frame is not one MessagePack string (tunnel uses MsgPack only)");
        return NULL;
    }
    memset(plain, 0, sizeof(plain));
    napi_value out;
    void *cpy = NULL;
    if (napi_create_buffer_copy(env, dec_len, (uint8_t *)dec, &cpy, &out) != napi_ok) return NULL;
    (void)cpy;
    return out;
}

static napi_value TunnelSessionPackSync(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value argv[1];
    if (napi_get_cb_info(env, info, &argc, argv, NULL, NULL) != napi_ok) return NULL;
    if (argc < 1) {
        set_error(env, "expected (sessionState: Buffer 200 bytes)");
        return NULL;
    }
    bool is_buf = false;
    if (napi_is_buffer(env, argv[0], &is_buf) != napi_ok) return NULL;
    if (!is_buf) {
        set_error(env, "sessionState must be a Buffer");
        return NULL;
    }
    uint8_t *st = NULL;
    size_t st_len = 0;
    if (napi_get_buffer_info(env, argv[0], (void **)&st, &st_len) != napi_ok) return NULL;
    if (st_len != FIPS203_TUNNEL_SESSION_STATE_BYTES) {
        set_error(env, "sessionState must be exactly 200 bytes");
        return NULL;
    }
    fips203_tunnel_session_core_t session;
    memcpy(&session, st, sizeof(session));
    uint8_t packed[FIPS203_TUNNEL_SESSION_PACKED_BYTES];
    if (fips203_session_pack(&session, packed, sizeof(packed)) != 0) {
        memset(&session, 0, sizeof(session));
        set_error(env, "tunnelSessionPackSync failed");
        return NULL;
    }
    memset(&session, 0, sizeof(session));
    napi_value out;
    void *cpy = NULL;
    if (napi_create_buffer_copy(env, sizeof(packed), packed, &cpy, &out) != napi_ok) return NULL;
    (void)cpy;
    return out;
}

static napi_value TunnelSessionUnpackSync(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value argv[1];
    if (napi_get_cb_info(env, info, &argc, argv, NULL, NULL) != napi_ok) return NULL;
    if (argc < 1) {
        set_error(env, "expected (packed: Buffer 216 bytes)");
        return NULL;
    }
    bool is_buf = false;
    if (napi_is_buffer(env, argv[0], &is_buf) != napi_ok) return NULL;
    if (!is_buf) {
        set_error(env, "packed must be a Buffer");
        return NULL;
    }
    uint8_t *packed = NULL;
    size_t packed_len = 0;
    if (napi_get_buffer_info(env, argv[0], (void **)&packed, &packed_len) != napi_ok) return NULL;
    if (packed_len != FIPS203_TUNNEL_SESSION_PACKED_BYTES) {
        set_error(env, "packed must be exactly 216 bytes");
        return NULL;
    }
    fips203_tunnel_session_core_t session;
    memset(&session, 0, sizeof(session));
    if (fips203_session_unpack(packed, packed_len, &session) != 0) {
        set_error(env, "tunnelSessionUnpackSync failed (bad pack header or version)");
        return NULL;
    }
    napi_value out;
    void *cpy = NULL;
    if (napi_create_buffer_copy(env, sizeof(session), &session, &cpy, &out) != napi_ok) return NULL;
    (void)cpy;
    return out;
}

static napi_value ExportTunnelFrameSizes(napi_env env, napi_callback_info info) {
    (void)info;
    napi_value o, v;
    if (napi_create_object(env, &o) != napi_ok) return NULL;
#define SETU32(name, val)                                                                                              \
    do {                                                                                                               \
        if (napi_create_uint32(env, (uint32_t)(val), &v) != napi_ok) return NULL;                                      \
        if (napi_set_named_property(env, o, name, v) != napi_ok) return NULL;                                         \
    } while (0)
    SETU32("SESSION_STATE_BYTES", (uint32_t)FIPS203_TUNNEL_SESSION_STATE_BYTES);
    SETU32("SESSION_PACKED_BYTES", (uint32_t)FIPS203_TUNNEL_SESSION_PACKED_BYTES);
    SETU32("SESSION_PACK_HEADER_U32_BE_0", FIPS203_TUNNEL_SESSION_PACK_HEADER_U32_BE_0);
    SETU32("SESSION_PACK_HEADER_U32_BE_1", FIPS203_TUNNEL_SESSION_PACK_HEADER_U32_BE_1);
    SETU32("MAX_MSG", FIPS203_TUNNEL_MAX_MSG);
    SETU32("MAX_WIRE", FIPS203_TUNNEL_MAX_WIRE);
    SETU32("TAG", FIPS203_TUNNEL_TAG);
#undef SETU32
    return o;
}

static napi_value ExportSizes(napi_env env, napi_callback_info info) {
    (void)info;
    napi_value o, v;
    if (napi_create_object(env, &o) != napi_ok) return NULL;
    if (napi_create_uint32(env, (uint32_t)MLKEM768_EK_SIZE, &v) != napi_ok) return NULL;
    if (napi_set_named_property(env, o, "MLKEM768_EK_SIZE", v) != napi_ok) return NULL;
    if (napi_create_uint32(env, (uint32_t)MLKEM768_DK_SIZE, &v) != napi_ok) return NULL;
    if (napi_set_named_property(env, o, "MLKEM768_DK_SIZE", v) != napi_ok) return NULL;
    if (napi_create_uint32(env, (uint32_t)MLKEM768_CT_SIZE, &v) != napi_ok) return NULL;
    if (napi_set_named_property(env, o, "MLKEM768_CT_SIZE", v) != napi_ok) return NULL;
    if (napi_create_uint32(env, (uint32_t)MLKEM768_SS_SIZE, &v) != napi_ok) return NULL;
    if (napi_set_named_property(env, o, "MLKEM768_SS_SIZE", v) != napi_ok) return NULL;
    if (napi_create_uint32(env, (uint32_t)MLKEM_SEED_SIZE, &v) != napi_ok) return NULL;
    if (napi_set_named_property(env, o, "MLKEM_SEED_SIZE", v) != napi_ok) return NULL;
    return o;
}

static napi_value Init(napi_env env, napi_value exports) {
    napi_property_descriptor props[] = {
        {"mlkem768KeygenSync", NULL, Mlkem768KeygenSync, NULL, NULL, NULL, napi_default, NULL},
        {"mlkem768EncapsSync", NULL, Mlkem768EncapsSync, NULL, NULL, NULL, napi_default, NULL},
        {"mlkem768DecapsSync", NULL, Mlkem768DecapsSync, NULL, NULL, NULL, napi_default, NULL},
        {"getSizes", NULL, ExportSizes, NULL, NULL, NULL, napi_default, NULL},
        {"tunnelSendAsciiLineSync", NULL, TunnelSendAsciiLineSync, NULL, NULL, NULL, napi_default, NULL},
        {"tunnelRecvAsciiLineSync", NULL, TunnelRecvAsciiLineSync, NULL, NULL, NULL, napi_default, NULL},
        {"tunnelSessionPackSync", NULL, TunnelSessionPackSync, NULL, NULL, NULL, napi_default, NULL},
        {"tunnelSessionUnpackSync", NULL, TunnelSessionUnpackSync, NULL, NULL, NULL, napi_default, NULL},
        {"getTunnelFrameSizes", NULL, ExportTunnelFrameSizes, NULL, NULL, NULL, napi_default, NULL},
    };
    if (napi_define_properties(env, exports, sizeof(props) / sizeof(props[0]), props) != napi_ok) return NULL;
    return exports;
}

NAPI_MODULE(NODE_GYP_MODULE_NAME, Init)
