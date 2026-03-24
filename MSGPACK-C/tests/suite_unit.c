#include "framework.h"
#include "msgpack/msgpack.h"
#include <stdlib.h>
#include <string.h>

static void test_buffer_init_free(void) {
    msgpack_buffer buf;
    ASSERT_EQ_INT(0, msgpack_buffer_init(&buf, 64));
    ASSERT_NONNULL(buf.data);
    ASSERT_EQ_SIZE(64, buf.capacity);
    ASSERT_EQ_SIZE(0, buf.length);
    msgpack_buffer_free(&buf);
    ASSERT_NULL(buf.data);
}

static void test_buffer_append(void) {
    msgpack_buffer buf;
    ASSERT_EQ_INT(0, msgpack_buffer_init(&buf, 4));
    uint8_t one[] = { 1, 2, 3 };
    ASSERT_EQ_INT(0, msgpack_buffer_append(&buf, one, 3));
    ASSERT_EQ_SIZE(3, buf.length);
    ASSERT_EQ_INT(0, msgpack_buffer_append(&buf, one, 3));
    ASSERT_EQ_SIZE(6, buf.length);
    msgpack_buffer_free(&buf);
}

static void test_pack_nil_bool(void) {
    msgpack_buffer buf;
    ASSERT_EQ_INT(0, msgpack_buffer_init(&buf, 16));
    ASSERT_EQ_INT(0, msgpack_pack_nil(&buf));
    ASSERT_EQ_SIZE(1, buf.length);
    ASSERT_EQ_INT(0xC0, buf.data[0]);
    ASSERT_EQ_INT(0, msgpack_pack_bool(&buf, true));
    ASSERT_EQ_INT(0xC3, buf.data[1]);
    ASSERT_EQ_INT(0, msgpack_pack_bool(&buf, false));
    ASSERT_EQ_INT(0xC2, buf.data[2]);
    msgpack_buffer_free(&buf);
}

static void test_pack_int_uint(void) {
    msgpack_buffer buf;
    ASSERT_EQ_INT(0, msgpack_buffer_init(&buf, 64));
    ASSERT_EQ_INT(0, msgpack_pack_uint(&buf, 0));
    ASSERT_EQ_INT(0, buf.data[0]);
    ASSERT_EQ_INT(0, msgpack_pack_uint(&buf, 127));
    ASSERT_EQ_INT(0x7F, buf.data[1]);
    ASSERT_EQ_INT(0, msgpack_pack_int(&buf, -1));
    ASSERT_EQ_INT(0xFF, buf.data[2]);
    msgpack_buffer_free(&buf);
}

static void test_pack_str_bin(void) {
    msgpack_buffer buf;
    ASSERT_EQ_INT(0, msgpack_buffer_init(&buf, 64));
    ASSERT_EQ_INT(0, msgpack_pack_str(&buf, "hello", 5));
    ASSERT_TRUE(buf.length >= 6);
    ASSERT_EQ_INT(0xA5, buf.data[0]);
    uint8_t bin[] = { 0xde, 0xad };
    ASSERT_EQ_INT(0, msgpack_pack_bin(&buf, bin, 2));
    ASSERT_EQ_INT(0xC4, buf.data[6]);
    msgpack_buffer_free(&buf);
}

static void test_serializer_roundtrip_nil(void) {
    msgpack_serializer ser;
    msgpack_reader reader;
    msgpack_object obj = { .type = MSGPACK_TYPE_NIL };
    ASSERT_EQ_INT(0, msgpack_serializer_init(&ser, 64));
    ASSERT_EQ_INT(0, msgpack_serialize(&ser, &obj));
    ASSERT_EQ_SIZE(1, ser.buffer.length);
    msgpack_reader_init(&reader, ser.buffer.data, ser.buffer.length);
    msgpack_object out = { 0 };
    ASSERT_EQ_INT(0, msgpack_read_object(&reader, &out));
    ASSERT_EQ_INT((int)MSGPACK_TYPE_NIL, (int)out.type);
    msgpack_serializer_free(&ser);
}

static void test_reader_truncated_fails(void) {
    uint8_t one[] = { 0xA5 }; /* fixstr 5 bytes but no payload */
    msgpack_reader reader;
    msgpack_reader_init(&reader, one, 1);
    msgpack_object out = { 0 };
    ASSERT_EQ_INT(-1, msgpack_read_object(&reader, &out));
}

static void test_pack_null_str_fails(void) {
    msgpack_buffer buf;
    ASSERT_EQ_INT(0, msgpack_buffer_init(&buf, 64));
    ASSERT_EQ_INT(-1, msgpack_pack_str(&buf, NULL, 5));
    msgpack_buffer_free(&buf);
}

void suite_unit_register(void) {
    msgpack_test_register("unit/buffer_init_free", test_buffer_init_free);
    msgpack_test_register("unit/buffer_append", test_buffer_append);
    msgpack_test_register("unit/pack_nil_bool", test_pack_nil_bool);
    msgpack_test_register("unit/pack_int_uint", test_pack_int_uint);
    msgpack_test_register("unit/pack_str_bin", test_pack_str_bin);
    msgpack_test_register("unit/serializer_roundtrip_nil", test_serializer_roundtrip_nil);
    msgpack_test_register("unit/reader_truncated_fails", test_reader_truncated_fails);
    msgpack_test_register("unit/pack_null_str_fails", test_pack_null_str_fails);
}
