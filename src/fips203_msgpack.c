/*
 * MessagePack helpers using in-tree MSGPACK-C (MSGPACK-C/include, MSGPACK-C/src).
 * Tunnel-only: ASCII → MsgPack string bytes → encrypt; decrypt → MsgPack → display.
 */
#include "fips203_frame.h"
#include "fips203_msgpack.h"
#include "msgpack/msgpack.h"
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int fips203_msgpack_ascii_valid(const uint8_t *s, size_t len) {
    for (size_t i = 0; i < len; i++) {
        if (s[i] > 0x7Fu) return 0;
    }
    return 1;
}

static int pack_ascii_str(const uint8_t *ascii, size_t len, uint8_t *out, size_t out_cap, size_t *out_len) {
    if (len > (size_t)FIPS203_TUNNEL_MAX_MSG) return -1;
    msgpack_buffer buf;
    memset(&buf, 0, sizeof(buf));
    if (msgpack_buffer_init(&buf, len + 64) != 0) return -1;
    if (msgpack_pack_str(&buf, (const char *)ascii, len) != 0) {
        msgpack_buffer_free(&buf);
        return -1;
    }
    if (buf.length > out_cap) {
        msgpack_buffer_free(&buf);
        return -1;
    }
    memcpy(out, buf.data, buf.length);
    *out_len = buf.length;
    msgpack_buffer_free(&buf);
    return 0;
}

int fips203_msgpack_pack_line(const uint8_t *ascii, size_t len, uint8_t *out, size_t out_cap, size_t *out_len) {
    if (!fips203_msgpack_ascii_valid(ascii, len)) return -1;
    return pack_ascii_str(ascii, len, out, out_cap, out_len);
}

static int sn_append(char *out, size_t cap, size_t *off, const char *fmt, ...) {
    if (*off >= cap) return -1;
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(out + *off, cap > *off ? cap - *off : 0, fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= cap - *off) return -1;
    *off += (size_t)n;
    return 0;
}

static int append_str_escaped(const char *s, uint32_t sz, char *out, size_t cap, size_t *off) {
    if (sn_append(out, cap, off, "\"") != 0) return -1;
    for (uint32_t i = 0; i < sz; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '\\' || c == '"') {
            if (sn_append(out, cap, off, "\\%c", c) != 0) return -1;
        } else if (c >= 32 && c < 127) {
            if (sn_append(out, cap, off, "%c", (char)c) != 0) return -1;
        } else {
            if (sn_append(out, cap, off, "\\x%02x", (unsigned)c) != 0) return -1;
        }
    }
    return sn_append(out, cap, off, "\"");
}

static int is_str_type(msgpack_type t) {
    return t == MSGPACK_TYPE_FIXSTR || t == MSGPACK_TYPE_STR8 || t == MSGPACK_TYPE_STR16 || t == MSGPACK_TYPE_STR32 ||
           t == MSGPACK_TYPE_STR;
}

static int is_bin_type(msgpack_type t) {
    return t == MSGPACK_TYPE_BIN8 || t == MSGPACK_TYPE_BIN16 || t == MSGPACK_TYPE_BIN32;
}

static int is_array_type(msgpack_type t) {
    return t == MSGPACK_TYPE_FIXARRAY || t == MSGPACK_TYPE_ARRAY16 || t == MSGPACK_TYPE_ARRAY32 || t == MSGPACK_TYPE_ARRAY;
}

static int is_map_type(msgpack_type t) {
    return t == MSGPACK_TYPE_FIXMAP || t == MSGPACK_TYPE_MAP16 || t == MSGPACK_TYPE_MAP32 || t == MSGPACK_TYPE_MAP;
}

static int fmt_obj(const msgpack_object *obj, char *out, size_t cap, size_t *off, int depth) {
    if (depth > 48) return -1;
    switch (obj->type) {
    case MSGPACK_TYPE_NIL:
        return sn_append(out, cap, off, "nil");
    case MSGPACK_TYPE_BOOL:
        return sn_append(out, cap, off, obj->as.b ? "true" : "false");
    case MSGPACK_TYPE_POSITIVE_FIXINT:
        return sn_append(out, cap, off, "%llu", (unsigned long long)obj->as.u);
    case MSGPACK_TYPE_NEGATIVE_FIXINT:
        return sn_append(out, cap, off, "%lld", (long long)obj->as.i);
    case MSGPACK_TYPE_UINT8:
    case MSGPACK_TYPE_UINT16:
    case MSGPACK_TYPE_UINT32:
    case MSGPACK_TYPE_UINT64:
        return sn_append(out, cap, off, "%llu", (unsigned long long)obj->as.u);
    case MSGPACK_TYPE_INT8:
    case MSGPACK_TYPE_INT16:
    case MSGPACK_TYPE_INT32:
    case MSGPACK_TYPE_INT64:
        return sn_append(out, cap, off, "%lld", (long long)obj->as.i);
    case MSGPACK_TYPE_FLOAT32:
    case MSGPACK_TYPE_FLOAT64:
        return sn_append(out, cap, off, "%.17g", obj->as.f);
    case MSGPACK_TYPE_TIMESTAMP:
        return sn_append(out, cap, off, "timestamp(%lld)", (long long)obj->as.timestamp);
    default:
        break;
    }
    if (is_str_type(obj->type)) {
        return append_str_escaped(obj->as.str.ptr, obj->as.str.size, out, cap, off);
    }
    if (is_bin_type(obj->type)) {
        if (sn_append(out, cap, off, "bin(") != 0) return -1;
        uint32_t maxshow = obj->as.bin.size > 48 ? 48u : obj->as.bin.size;
        for (uint32_t i = 0; i < maxshow; i++) {
            if (sn_append(out, cap, off, "%02x", obj->as.bin.ptr[i]) != 0) return -1;
        }
        if (obj->as.bin.size > 48) {
            if (sn_append(out, cap, off, "...") != 0) return -1;
        }
        return sn_append(out, cap, off, ")");
    }
    if (is_array_type(obj->type)) {
        if (sn_append(out, cap, off, "[") != 0) return -1;
        for (uint32_t i = 0; i < obj->as.array.size; i++) {
            if (i > 0 && sn_append(out, cap, off, ",") != 0) return -1;
            if (fmt_obj(&obj->as.array.ptr[i], out, cap, off, depth + 1) != 0) return -1;
        }
        return sn_append(out, cap, off, "]");
    }
    if (is_map_type(obj->type)) {
        if (sn_append(out, cap, off, "{") != 0) return -1;
        for (uint32_t i = 0; i < obj->as.map.size; i++) {
            if (i > 0 && sn_append(out, cap, off, ",") != 0) return -1;
            if (fmt_obj(&obj->as.map.ptr[i].key, out, cap, off, depth + 1) != 0) return -1;
            if (sn_append(out, cap, off, ":") != 0) return -1;
            if (fmt_obj(&obj->as.map.ptr[i].value, out, cap, off, depth + 1) != 0) return -1;
        }
        return sn_append(out, cap, off, "}");
    }
    if (obj->type == MSGPACK_TYPE_EXT8 || obj->type == MSGPACK_TYPE_EXT16 || obj->type == MSGPACK_TYPE_EXT32 ||
        obj->type == MSGPACK_TYPE_FIXEXT1 || obj->type == MSGPACK_TYPE_FIXEXT2 || obj->type == MSGPACK_TYPE_FIXEXT4 ||
        obj->type == MSGPACK_TYPE_FIXEXT8 || obj->type == MSGPACK_TYPE_FIXEXT16) {
        return sn_append(out, cap, off, "ext(type=%d,len=%u)", (int)obj->as.ext.type, (unsigned)obj->as.ext.size);
    }
    return sn_append(out, cap, off, "(type=%d)", (int)obj->type);
}

int fips203_msgpack_format_decoded(const uint8_t *data, size_t len, char *buf, size_t bufsz) {
    if (bufsz == 0) return -1;
    msgpack_reader r;
    msgpack_reader_init(&r, data, len);
    msgpack_reader_set_limits(&r, 64, 8u * 1024u * 1024u);
    msgpack_object obj;
    memset(&obj, 0, sizeof(obj));
    if (msgpack_read_object(&r, &obj) != 0) return -1;
    if (r.position != len) {
        msgpack_object_free(&obj);
        return -1;
    }
    size_t off = 0;
    buf[0] = '\0';
    int rc = fmt_obj(&obj, buf, bufsz, &off, 0);
    msgpack_object_free(&obj);
    return rc == 0 ? 0 : -1;
}

int fips203_msgpack_decode_string_only(const uint8_t *data, size_t len, char *buf, size_t bufsz, size_t *out_len) {
    if (!out_len || bufsz == 0) return -1;
    msgpack_reader r;
    msgpack_reader_init(&r, data, len);
    msgpack_reader_set_limits(&r, 64, 8u * 1024u * 1024u);
    msgpack_object obj;
    memset(&obj, 0, sizeof(obj));
    if (msgpack_read_object(&r, &obj) != 0) return -1;
    if (r.position != len) {
        msgpack_object_free(&obj);
        return -1;
    }
    if (!is_str_type(obj.type)) {
        msgpack_object_free(&obj);
        return -1;
    }
    uint32_t sz = obj.as.str.size;
    if ((size_t)sz >= bufsz) {
        msgpack_object_free(&obj);
        return -1;
    }
    memcpy(buf, obj.as.str.ptr, (size_t)sz);
    buf[sz] = '\0';
    *out_len = (size_t)sz;
    msgpack_object_free(&obj);
    return 0;
}

static int msgpack_is_quit_str(const uint8_t *p, uint32_t n) {
    msgpack_reader r;
    msgpack_reader_init(&r, p, n);
    msgpack_reader_set_limits(&r, 8, 65536);
    msgpack_object obj;
    memset(&obj, 0, sizeof(obj));
    if (msgpack_read_object(&r, &obj) != 0) return 0;
    if (r.position != n) {
        msgpack_object_free(&obj);
        return 0;
    }
    int ok = 0;
    if (is_str_type(obj.type) && obj.as.str.size == 4 && memcmp(obj.as.str.ptr, "quit", 4) == 0) ok = 1;
    msgpack_object_free(&obj);
    return ok;
}

int fips203_payload_is_quit(const uint8_t *p, uint32_t n) { return msgpack_is_quit_str(p, n); }
