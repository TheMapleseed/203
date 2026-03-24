#include "framework.h"
#include "msgpack/msgpack.h"
#include <stdlib.h>
#include <string.h>

static void roundtrip_one(msgpack_object *obj) {
    msgpack_serializer ser;
    msgpack_reader reader;
    msgpack_object out = { 0 };
    ASSERT_EQ_INT(0, msgpack_serializer_init(&ser, 1024));
    ASSERT_EQ_INT(0, msgpack_serialize(&ser, obj));
    msgpack_reader_init(&reader, ser.buffer.data, ser.buffer.length);
    ASSERT_EQ_INT(0, msgpack_read_object(&reader, &out));
    /* Decoder may return fixint types instead of int64/uint64; compare value, not type. */
    switch (obj->type) {
        case MSGPACK_TYPE_NIL:
            ASSERT_EQ_INT((int)MSGPACK_TYPE_NIL, (int)out.type);
            break;
        case MSGPACK_TYPE_BOOL:
            ASSERT_EQ_INT((int)MSGPACK_TYPE_BOOL, (int)out.type);
            ASSERT_TRUE(obj->as.b == out.as.b);
            break;
        case MSGPACK_TYPE_POSITIVE_FIXINT:
        case MSGPACK_TYPE_UINT8:
        case MSGPACK_TYPE_UINT16:
        case MSGPACK_TYPE_UINT32:
        case MSGPACK_TYPE_UINT64:
            ASSERT_TRUE(obj->as.u == out.as.u);
            break;
        case MSGPACK_TYPE_NEGATIVE_FIXINT:
        case MSGPACK_TYPE_INT8:
        case MSGPACK_TYPE_INT16:
        case MSGPACK_TYPE_INT32:
        case MSGPACK_TYPE_INT64:
            ASSERT_TRUE(obj->as.i == out.as.i);
            break;
        case MSGPACK_TYPE_FIXSTR:
        case MSGPACK_TYPE_STR8:
        case MSGPACK_TYPE_STR16:
        case MSGPACK_TYPE_STR32:
            ASSERT_EQ_SIZE(obj->as.str.size, out.as.str.size);
            ASSERT_TRUE(memcmp(obj->as.str.ptr, out.as.str.ptr, obj->as.str.size) == 0);
            break;
        case MSGPACK_TYPE_TIMESTAMP:
            ASSERT_TRUE(obj->as.timestamp == out.as.timestamp);
            break;
        case MSGPACK_TYPE_FIXARRAY:
        case MSGPACK_TYPE_ARRAY16:
        case MSGPACK_TYPE_ARRAY32:
            ASSERT_EQ_SIZE(obj->as.array.size, out.as.array.size);
            break;
        case MSGPACK_TYPE_FIXMAP:
        case MSGPACK_TYPE_MAP16:
        case MSGPACK_TYPE_MAP32:
            ASSERT_EQ_SIZE(obj->as.map.size, out.as.map.size);
            break;
        default:
            break;
    }
    msgpack_object_free(&out);
    msgpack_serializer_free(&ser);
}

static void test_roundtrip_nil(void) {
    msgpack_object obj = { .type = MSGPACK_TYPE_NIL };
    roundtrip_one(&obj);
}

static void test_roundtrip_bool(void) {
    msgpack_object obj = { .type = MSGPACK_TYPE_BOOL, .as.b = true };
    roundtrip_one(&obj);
    obj.as.b = false;
    roundtrip_one(&obj);
}

static void test_roundtrip_int(void) {
    msgpack_object obj = { .type = MSGPACK_TYPE_INT64, .as.i = 42 };
    roundtrip_one(&obj);
    obj.as.i = -100;
    roundtrip_one(&obj);
}

static void test_roundtrip_str(void) {
    const char *s = "hello";
    msgpack_object obj = { .type = MSGPACK_TYPE_STR, .as.str.ptr = s, .as.str.size = 5 };
    roundtrip_one(&obj);
}

static void test_roundtrip_timestamp(void) {
    msgpack_object obj = { .type = MSGPACK_TYPE_TIMESTAMP, .as.timestamp = 1704067200 };
    roundtrip_one(&obj);
}

static void test_roundtrip_array(void) {
    msgpack_object obj = { .type = MSGPACK_TYPE_ARRAY };
    obj.as.array.size = 3;
    obj.as.array.ptr = malloc(3 * sizeof(msgpack_object));
    ASSERT_NONNULL(obj.as.array.ptr);
    obj.as.array.ptr[0].type = MSGPACK_TYPE_INT64; obj.as.array.ptr[0].as.i = 1;
    obj.as.array.ptr[1].type = MSGPACK_TYPE_INT64; obj.as.array.ptr[1].as.i = 2;
    obj.as.array.ptr[2].type = MSGPACK_TYPE_INT64; obj.as.array.ptr[2].as.i = 3;
    roundtrip_one(&obj);
    msgpack_object_free(&obj);
}

static void test_roundtrip_map(void) {
    msgpack_object obj = { .type = MSGPACK_TYPE_MAP };
    obj.as.map.size = 2;
    obj.as.map.ptr = malloc(2 * sizeof(msgpack_object_kv));
    ASSERT_NONNULL(obj.as.map.ptr);
    obj.as.map.ptr[0].key.type = MSGPACK_TYPE_STR;
    obj.as.map.ptr[0].key.as.str.ptr = "a"; obj.as.map.ptr[0].key.as.str.size = 1;
    obj.as.map.ptr[0].value.type = MSGPACK_TYPE_INT64; obj.as.map.ptr[0].value.as.i = 1;
    obj.as.map.ptr[1].key.type = MSGPACK_TYPE_STR;
    obj.as.map.ptr[1].key.as.str.ptr = "b"; obj.as.map.ptr[1].key.as.str.size = 1;
    obj.as.map.ptr[1].value.type = MSGPACK_TYPE_INT64; obj.as.map.ptr[1].value.as.i = 2;
    roundtrip_one(&obj);
    msgpack_object_free(&obj);
}

void suite_roundtrip_register(void) {
    msgpack_test_register("roundtrip/nil", test_roundtrip_nil);
    msgpack_test_register("roundtrip/bool", test_roundtrip_bool);
    msgpack_test_register("roundtrip/int", test_roundtrip_int);
    msgpack_test_register("roundtrip/str", test_roundtrip_str);
    msgpack_test_register("roundtrip/timestamp", test_roundtrip_timestamp);
    msgpack_test_register("roundtrip/array", test_roundtrip_array);
    msgpack_test_register("roundtrip/map", test_roundtrip_map);
}
