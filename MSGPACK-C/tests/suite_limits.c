#include "framework.h"
#include "msgpack/msgpack.h"
#include <stdlib.h>
#include <string.h>

static void test_max_depth_rejected(void) {
    /* Encode [[[]]] - depth 0=top, 1=middle, 2=inner. Set max_depth=1 so depth 2 is rejected. */
    msgpack_buffer buf;
    msgpack_buffer_init(&buf, 64);
    msgpack_pack_array(&buf, 1);
    msgpack_pack_array(&buf, 1);
    msgpack_pack_array(&buf, 0);
    msgpack_reader reader;
    msgpack_reader_init(&reader, buf.data, buf.length);
    msgpack_reader_set_limits(&reader, 1, 0); /* allow depth 0,1 only; inner array at depth 2 fails */
    msgpack_object obj = { 0 };
    ASSERT_EQ_INT(-1, msgpack_read_object(&reader, &obj));
    msgpack_buffer_free(&buf);
}

static void test_max_depth_accepted(void) {
    /* Same payload, max_depth=3 should succeed */
    msgpack_buffer buf;
    msgpack_buffer_init(&buf, 64);
    msgpack_pack_array(&buf, 1);
    msgpack_pack_array(&buf, 1);
    msgpack_pack_array(&buf, 0);
    msgpack_reader reader;
    msgpack_reader_init(&reader, buf.data, buf.length);
    msgpack_reader_set_limits(&reader, 3, 0);
    msgpack_object obj = { 0 };
    ASSERT_EQ_INT(0, msgpack_read_object(&reader, &obj));
    ASSERT_EQ_INT((int)MSGPACK_TYPE_FIXARRAY, (int)obj.type);
    msgpack_object_free(&obj);
    msgpack_buffer_free(&buf);
}

static void test_max_alloc_rejected(void) {
    /* Array of 100 elements -> alloc 100 * sizeof(msgpack_object). Set max_total_alloc tiny. */
    msgpack_buffer buf;
    msgpack_buffer_init(&buf, 1024);
    msgpack_pack_array(&buf, 100);
    for (int i = 0; i < 100; i++)
        msgpack_pack_int(&buf, i);
    msgpack_reader reader;
    msgpack_reader_init(&reader, buf.data, buf.length);
    msgpack_reader_set_limits(&reader, 0, 100); /* only 100 bytes alloc allowed */
    msgpack_object obj = { 0 };
    ASSERT_EQ_INT(-1, msgpack_read_object(&reader, &obj));
    msgpack_buffer_free(&buf);
}

static void test_free_with_limit(void) {
    /* Build small array, free with limit 1 (should still free the block, just cap iteration) */
    msgpack_object obj = { .type = MSGPACK_TYPE_ARRAY };
    obj.as.array.size = 2;
    obj.as.array.ptr = malloc(2 * sizeof(msgpack_object));
    ASSERT_NONNULL(obj.as.array.ptr);
    obj.as.array.ptr[0].type = MSGPACK_TYPE_NIL;
    obj.as.array.ptr[1].type = MSGPACK_TYPE_NIL;
    msgpack_object_free_ex_with_limit(&obj, NULL, 1); /* cap at 1 element */
}

static void test_limits_zero_means_unlimited(void) {
    /* max_depth=0, max_total_alloc=0 -> no limit, normal decode */
    msgpack_buffer buf;
    msgpack_buffer_init(&buf, 64);
    msgpack_pack_array(&buf, 1);
    msgpack_pack_array(&buf, 0);
    msgpack_reader reader;
    msgpack_reader_init(&reader, buf.data, buf.length);
    msgpack_reader_set_limits(&reader, 0, 0);
    msgpack_object obj = { 0 };
    ASSERT_EQ_INT(0, msgpack_read_object(&reader, &obj));
    msgpack_object_free(&obj);
    msgpack_buffer_free(&buf);
}

void suite_limits_register(void) {
    msgpack_test_register("limits/max_depth_rejected", test_max_depth_rejected);
    msgpack_test_register("limits/max_depth_accepted", test_max_depth_accepted);
    msgpack_test_register("limits/max_alloc_rejected", test_max_alloc_rejected);
    msgpack_test_register("limits/free_with_limit", test_free_with_limit);
    msgpack_test_register("limits/zero_means_unlimited", test_limits_zero_means_unlimited);
}
