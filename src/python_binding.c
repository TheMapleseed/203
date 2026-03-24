/*
 * CPython extension: ML-KEM-768 + FIPS203TUNNEL-GCM tunnel (mirrors js/ N-API surface).
 * Tunnel application data: 7-bit ASCII lines ↔ one MsgPack string per frame only (same as fips203_tunnel).
 * Mutable session: bytearray length SESSION_STATE_BYTES (200).
 */
#define PY_SSIZE_T_CLEAN
#include "fips203_frame.h"
#include "fips203_msgpack.h"
#include "mlkem.h"
#include "params.h"
#include <Python.h>
#include <string.h>

static int require_bytearray_session(PyObject *obj, uint8_t **out, Py_ssize_t *out_len) {
    if (!PyByteArray_Check(obj)) {
        PyErr_SetString(PyExc_TypeError, "session_state must be bytearray of length 200 (mutable)");
        return -1;
    }
    *out_len = PyByteArray_GET_SIZE(obj);
    if (*out_len != (Py_ssize_t)FIPS203_TUNNEL_SESSION_STATE_BYTES) {
        PyErr_SetString(PyExc_ValueError, "session_state must be exactly 200 bytes");
        return -1;
    }
    *out = (uint8_t *)PyByteArray_AS_STRING(obj);
    return 0;
}

static PyObject *py_mlkem768_keygen(PyObject *self, PyObject *args) {
    (void)self;
    const char *seed;
    Py_ssize_t seed_len;
    if (!PyArg_ParseTuple(args, "y#", &seed, &seed_len)) return NULL;
    if (seed_len != MLKEM_SEED_SIZE) {
        PyErr_SetString(PyExc_ValueError, "seed must be exactly 32 bytes");
        return NULL;
    }
    uint8_t ek[MLKEM768_EK_SIZE], dk[MLKEM768_DK_SIZE];
    mlkem768_keygen(ek, dk, (const uint8_t *)seed);
    PyObject *oek = PyBytes_FromStringAndSize((const char *)ek, (Py_ssize_t)MLKEM768_EK_SIZE);
    PyObject *odk = PyBytes_FromStringAndSize((const char *)dk, (Py_ssize_t)MLKEM768_DK_SIZE);
    memset(ek, 0, sizeof(ek));
    memset(dk, 0, sizeof(dk));
    if (!oek || !odk) {
        Py_XDECREF(oek);
        Py_XDECREF(odk);
        return NULL;
    }
    PyObject *d = PyDict_New();
    if (!d || PyDict_SetItemString(d, "ek", oek) != 0 || PyDict_SetItemString(d, "dk", odk) != 0) {
        Py_DECREF(oek);
        Py_DECREF(odk);
        Py_XDECREF(d);
        return NULL;
    }
    Py_DECREF(oek);
    Py_DECREF(odk);
    return d;
}

static PyObject *py_mlkem768_encaps(PyObject *self, PyObject *args) {
    (void)self;
    const char *ek, *m;
    Py_ssize_t ek_len, m_len;
    if (!PyArg_ParseTuple(args, "y#y#", &ek, &ek_len, &m, &m_len)) return NULL;
    if (ek_len != MLKEM768_EK_SIZE || m_len != 32) {
        PyErr_SetString(PyExc_ValueError, "ek must be 1184 bytes and m must be 32 bytes");
        return NULL;
    }
    uint8_t ct[MLKEM768_CT_SIZE], ss[MLKEM768_SS_SIZE];
    mlkem768_encaps(ct, ss, (const uint8_t *)ek, (const uint8_t *)m);
    PyObject *oct = PyBytes_FromStringAndSize((const char *)ct, (Py_ssize_t)MLKEM768_CT_SIZE);
    PyObject *oss = PyBytes_FromStringAndSize((const char *)ss, (Py_ssize_t)MLKEM768_SS_SIZE);
    memset(ct, 0, sizeof(ct));
    memset(ss, 0, sizeof(ss));
    if (!oct || !oss) {
        Py_XDECREF(oct);
        Py_XDECREF(oss);
        return NULL;
    }
    PyObject *d = PyDict_New();
    if (!d || PyDict_SetItemString(d, "ct", oct) != 0 || PyDict_SetItemString(d, "ss", oss) != 0) {
        Py_DECREF(oct);
        Py_DECREF(oss);
        Py_XDECREF(d);
        return NULL;
    }
    Py_DECREF(oct);
    Py_DECREF(oss);
    return d;
}

static PyObject *py_mlkem768_decaps(PyObject *self, PyObject *args) {
    (void)self;
    const char *ct, *dk;
    Py_ssize_t ct_len, dk_len;
    if (!PyArg_ParseTuple(args, "y#y#", &ct, &ct_len, &dk, &dk_len)) return NULL;
    if (ct_len != MLKEM768_CT_SIZE || dk_len != MLKEM768_DK_SIZE) {
        PyErr_SetString(PyExc_ValueError, "ct must be 1088 bytes and dk must be 2400 bytes");
        return NULL;
    }
    uint8_t ss[MLKEM768_SS_SIZE];
    mlkem768_decaps(ss, (const uint8_t *)ct, (const uint8_t *)dk);
    PyObject *out = PyBytes_FromStringAndSize((const char *)ss, (Py_ssize_t)MLKEM768_SS_SIZE);
    memset(ss, 0, sizeof(ss));
    return out;
}

static PyObject *py_get_sizes(PyObject *self, PyObject *args) {
    (void)self;
    (void)args;
    PyObject *d = PyDict_New();
    if (!d) return NULL;
#define SET(name, val)                                                                                                 \
    do {                                                                                                               \
        PyObject *n = PyLong_FromUnsignedLong((unsigned long)(val));                                                   \
        if (!n || PyDict_SetItemString(d, name, n) != 0) {                                                             \
            Py_XDECREF(n);                                                                                             \
            Py_DECREF(d);                                                                                              \
            return NULL;                                                                                               \
        }                                                                                                              \
        Py_DECREF(n);                                                                                                  \
    } while (0)
    SET("MLKEM768_EK_SIZE", MLKEM768_EK_SIZE);
    SET("MLKEM768_DK_SIZE", MLKEM768_DK_SIZE);
    SET("MLKEM768_CT_SIZE", MLKEM768_CT_SIZE);
    SET("MLKEM768_SS_SIZE", MLKEM768_SS_SIZE);
    SET("MLKEM_SEED_SIZE", MLKEM_SEED_SIZE);
#undef SET
    return d;
}

static PyObject *py_get_tunnel_frame_sizes(PyObject *self, PyObject *args) {
    (void)self;
    (void)args;
    PyObject *d = PyDict_New();
    if (!d) return NULL;
#define SET(name, val)                                                                                                 \
    do {                                                                                                               \
        PyObject *n = PyLong_FromUnsignedLong((unsigned long)(val));                                                  \
        if (!n || PyDict_SetItemString(d, name, n) != 0) {                                                             \
            Py_XDECREF(n);                                                                                             \
            Py_DECREF(d);                                                                                              \
            return NULL;                                                                                               \
        }                                                                                                              \
        Py_DECREF(n);                                                                                                  \
    } while (0)
    SET("SESSION_STATE_BYTES", FIPS203_TUNNEL_SESSION_STATE_BYTES);
    SET("SESSION_PACKED_BYTES", FIPS203_TUNNEL_SESSION_PACKED_BYTES);
    SET("SESSION_PACK_HEADER_U32_BE_0", FIPS203_TUNNEL_SESSION_PACK_HEADER_U32_BE_0);
    SET("SESSION_PACK_HEADER_U32_BE_1", FIPS203_TUNNEL_SESSION_PACK_HEADER_U32_BE_1);
    SET("MAX_MSG", FIPS203_TUNNEL_MAX_MSG);
    SET("MAX_WIRE", FIPS203_TUNNEL_MAX_WIRE);
    SET("TAG", FIPS203_TUNNEL_TAG);
#undef SET
    return d;
}

static PyObject *py_tunnel_send_ascii_line(PyObject *self, PyObject *args) {
    (void)self;
    PyObject *session_obj;
    const char *ascii;
    Py_ssize_t ascii_len;
    if (!PyArg_ParseTuple(args, "Oy#", &session_obj, &ascii, &ascii_len)) return NULL;
    uint8_t *st = NULL;
    Py_ssize_t st_len = 0;
    if (require_bytearray_session(session_obj, &st, &st_len) != 0) return NULL;
    uint8_t mp[FIPS203_TUNNEL_MAX_MSG + 64];
    size_t mp_len = 0;
    if (fips203_msgpack_pack_line((const uint8_t *)ascii, (size_t)ascii_len, mp, sizeof(mp), &mp_len) != 0) {
        PyErr_SetString(PyExc_ValueError, "tunnel_send_ascii_line: not valid 7-bit ASCII or pack failed");
        return NULL;
    }
    if (mp_len > (size_t)FIPS203_TUNNEL_MAX_MSG) {
        PyErr_SetString(PyExc_ValueError, "tunnel_send_ascii_line: MsgPack payload exceeds MAX_MSG");
        return NULL;
    }
    fips203_tunnel_session_core_t session;
    memcpy(&session, st, sizeof(session));
    uint8_t stack_wire[FIPS203_TUNNEL_MAX_WIRE];
    uint32_t wire_len = 0;
    if (fips203_frame_seal(&session, mp, (uint32_t)mp_len, stack_wire, sizeof(stack_wire), &wire_len) != 0) {
        memset(&session, 0, sizeof(session));
        memset(mp, 0, sizeof(mp));
        PyErr_SetString(PyExc_ValueError, "tunnel_send_ascii_line: seal failed");
        return NULL;
    }
    memcpy(st, &session, sizeof(session));
    memset(&session, 0, sizeof(session));
    memset(mp, 0, sizeof(mp));
    return PyBytes_FromStringAndSize((const char *)stack_wire, (Py_ssize_t)wire_len);
}

static PyObject *py_tunnel_recv_ascii_line(PyObject *self, PyObject *args) {
    (void)self;
    PyObject *session_obj;
    const char *wire;
    Py_ssize_t wire_len;
    if (!PyArg_ParseTuple(args, "Oy#", &session_obj, &wire, &wire_len)) return NULL;
    uint8_t *st = NULL;
    Py_ssize_t st_len = 0;
    if (require_bytearray_session(session_obj, &st, &st_len) != 0) return NULL;
    if (wire_len > (Py_ssize_t)FIPS203_TUNNEL_MAX_WIRE) {
        PyErr_SetString(PyExc_ValueError, "wire frame too large");
        return NULL;
    }
    fips203_tunnel_session_core_t session;
    memcpy(&session, st, sizeof(session));
    uint8_t plain[FIPS203_TUNNEL_MAX_MSG];
    uint32_t n_out = 0;
    if (fips203_frame_open(&session, (const uint8_t *)wire, (uint32_t)wire_len, plain, &n_out) != 0) {
        memset(&session, 0, sizeof(session));
        PyErr_SetString(PyExc_ValueError, "tunnel_recv_ascii_line: open failed");
        return NULL;
    }
    memcpy(st, &session, sizeof(session));
    memset(&session, 0, sizeof(session));
    char dec[FIPS203_TUNNEL_MAX_MSG + 1];
    size_t dec_len = 0;
    if (fips203_msgpack_decode_string_only(plain, n_out, dec, sizeof(dec), &dec_len) != 0) {
        memset(plain, 0, sizeof(plain));
        PyErr_SetString(PyExc_ValueError,
                         "tunnel_recv_ascii_line: frame is not one MessagePack string (tunnel uses MsgPack only)");
        return NULL;
    }
    memset(plain, 0, sizeof(plain));
    return PyBytes_FromStringAndSize(dec, (Py_ssize_t)dec_len);
}

static PyObject *py_tunnel_session_pack(PyObject *self, PyObject *args) {
    (void)self;
    const char *st;
    Py_ssize_t st_len;
    if (!PyArg_ParseTuple(args, "y#", &st, &st_len)) return NULL;
    if (st_len != (Py_ssize_t)FIPS203_TUNNEL_SESSION_STATE_BYTES) {
        PyErr_SetString(PyExc_ValueError, "session must be exactly 200 bytes");
        return NULL;
    }
    fips203_tunnel_session_core_t session;
    memcpy(&session, st, sizeof(session));
    uint8_t packed[FIPS203_TUNNEL_SESSION_PACKED_BYTES];
    if (fips203_session_pack(&session, packed, sizeof(packed)) != 0) {
        memset(&session, 0, sizeof(session));
        PyErr_SetString(PyExc_RuntimeError, "tunnel_session_pack failed");
        return NULL;
    }
    memset(&session, 0, sizeof(session));
    return PyBytes_FromStringAndSize((const char *)packed, (Py_ssize_t)sizeof(packed));
}

static PyObject *py_tunnel_session_unpack(PyObject *self, PyObject *args) {
    (void)self;
    const char *packed;
    Py_ssize_t packed_len;
    if (!PyArg_ParseTuple(args, "y#", &packed, &packed_len)) return NULL;
    if (packed_len != (Py_ssize_t)FIPS203_TUNNEL_SESSION_PACKED_BYTES) {
        PyErr_SetString(PyExc_ValueError, "packed must be exactly 216 bytes");
        return NULL;
    }
    fips203_tunnel_session_core_t session;
    memset(&session, 0, sizeof(session));
    if (fips203_session_unpack((const uint8_t *)packed, (size_t)packed_len, &session) != 0) {
        PyErr_SetString(PyExc_ValueError, "tunnel_session_unpack failed (bad pack header or version)");
        return NULL;
    }
    return PyBytes_FromStringAndSize((const char *)&session, (Py_ssize_t)sizeof(session));
}

static PyMethodDef methods[] = {
    {"mlkem768_keygen", py_mlkem768_keygen, METH_VARARGS, "mlkem768_keygen(seed: bytes) -> dict with ek, dk"},
    {"mlkem768_encaps", py_mlkem768_encaps, METH_VARARGS, "mlkem768_encaps(ek, m) -> dict with ct, ss"},
    {"mlkem768_decaps", py_mlkem768_decaps, METH_VARARGS, "mlkem768_decaps(ct, dk) -> ss bytes"},
    {"get_sizes", py_get_sizes, METH_NOARGS, "ML-KEM size constants"},
    {"get_tunnel_frame_sizes", py_get_tunnel_frame_sizes, METH_NOARGS, "Tunnel frame / session buffer sizes"},
    {"tunnel_send_ascii_line", py_tunnel_send_ascii_line, METH_VARARGS,
     "tunnel_send_ascii_line(session, ascii_line: bytes) -> wire (MsgPack string frame only)"},
    {"tunnel_recv_ascii_line", py_tunnel_recv_ascii_line, METH_VARARGS,
     "tunnel_recv_ascii_line(session, wire: bytes) -> ascii_line bytes (MsgPack string only)"},
    {"tunnel_session_pack", py_tunnel_session_pack, METH_VARARGS, "tunnel_session_pack(session: bytes) -> packed bytes"},
    {"tunnel_session_unpack", py_tunnel_session_unpack, METH_VARARGS, "tunnel_session_unpack(packed: bytes) -> session bytes"},
    {NULL, NULL, 0, NULL},
};

static struct PyModuleDef module = {
    PyModuleDef_HEAD_INIT,
    .m_name = "_fips203",
    .m_doc = "Native ML-KEM-768 and FIPS203TUNNEL-GCM tunnel (ASCII lines as MsgPack strings per frame only).",
    .m_size = -1,
    .m_methods = methods,
};

PyMODINIT_FUNC PyInit__fips203(void) { return PyModule_Create(&module); }
