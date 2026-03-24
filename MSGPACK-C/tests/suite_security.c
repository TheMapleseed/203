#include "framework.h"
#include "msgpack/msgpack.h"
#include <stdlib.h>
#include <string.h>

static void test_str_claims_past_end(void) {
    /* fixstr 0xA5 = 5 bytes, but only 2 bytes in buffer -> decode should fail */
    uint8_t data[] = { 0xA5, 'a', 'b' };
    msgpack_reader reader;
    msgpack_reader_init(&reader, data, sizeof(data));
    msgpack_object obj = { 0 };
    ASSERT_EQ_INT(-1, msgpack_read_object(&reader, &obj));
}

static void test_bin_claims_past_end(void) {
    /* bin8 length 10, only 3 bytes follow */
    uint8_t data[] = { 0xC4, 10, 1, 2, 3 };
    msgpack_reader reader;
    msgpack_reader_init(&reader, data, sizeof(data));
    msgpack_object obj = { 0 };
    ASSERT_EQ_INT(-1, msgpack_read_object(&reader, &obj));
}

static void test_empty_buffer_fails(void) {
    msgpack_reader reader;
    msgpack_reader_init(&reader, NULL, 0);
    msgpack_object obj = { 0 };
    ASSERT_EQ_INT(-1, msgpack_read_object(&reader, &obj));
}

static void test_serialize_array_null_ptr_fails(void) {
    msgpack_object obj = { .type = MSGPACK_TYPE_ARRAY };
    obj.as.array.size = 2;
    obj.as.array.ptr = NULL; /* invalid */
    msgpack_serializer ser;
    msgpack_serializer_init(&ser, 64);
    ASSERT_EQ_INT(-1, msgpack_serialize(&ser, &obj));
    msgpack_serializer_free(&ser);
}

static void test_serialize_map_null_ptr_fails(void) {
    msgpack_object obj = { .type = MSGPACK_TYPE_MAP };
    obj.as.map.size = 1;
    obj.as.map.ptr = NULL;
    msgpack_serializer ser;
    msgpack_serializer_init(&ser, 64);
    ASSERT_EQ_INT(-1, msgpack_serialize(&ser, &obj));
    msgpack_serializer_free(&ser);
}

static void test_buffer_append_null_data_fails(void) {
    msgpack_buffer buf;
    msgpack_buffer_init(&buf, 64);
    ASSERT_EQ_INT(-1, msgpack_buffer_append(&buf, NULL, 5));
    msgpack_buffer_free(&buf);
}

static void test_read_bytes_overflow_safe(void) {
    /* Request read that would overflow position + len */
    uint8_t data[4] = { 0x00, 0x00, 0x00, 0x00 };
    msgpack_reader reader;
    msgpack_reader_init(&reader, data, 4);
    /* Try to read a str32 with size that would exceed buffer - we use 0xDB (str32) */
    /* str32 with size 0xFFFFFFFF would require 4 + 0xFFFFFFFF bytes */
    uint8_t evil[] = { 0xDB, 0xFF, 0xFF, 0xFF, 0xFF }; /* 5 bytes only */
    msgpack_reader_init(&reader, evil, sizeof(evil));
    msgpack_object obj = { 0 };
    ASSERT_EQ_INT(-1, msgpack_read_object(&reader, &obj));
}

void suite_security_register(void) {
    msgpack_test_register("security/str_claims_past_end", test_str_claims_past_end);
    msgpack_test_register("security/bin_claims_past_end", test_bin_claims_past_end);
    msgpack_test_register("security/empty_buffer_fails", test_empty_buffer_fails);
    msgpack_test_register("security/serialize_array_null_ptr_fails", test_serialize_array_null_ptr_fails);
    msgpack_test_register("security/serialize_map_null_ptr_fails", test_serialize_map_null_ptr_fails);
    msgpack_test_register("security/buffer_append_null_data_fails", test_buffer_append_null_data_fails);
    msgpack_test_register("security/read_bytes_overflow_safe", test_read_bytes_overflow_safe);
}
