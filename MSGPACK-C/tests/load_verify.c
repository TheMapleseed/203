/*
 * Load-verify binary: read MessagePack file, decode (with optional limits),
 * re-encode, decode again, verify. One log line to stdout for audit.
 * Usage: load_verify <file> [--max-depth N] [--max-alloc N]
 */
#include "msgpack/msgpack.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static int decode_encode_verify(const uint8_t *data, size_t len, size_t max_depth, size_t max_alloc,
                                int *out_result, long *out_ms) {
    msgpack_reader reader;
    msgpack_serializer serializer;
    msgpack_object obj = { 0 };
    msgpack_reader_init(&reader, data, len);
    msgpack_reader_set_limits(&reader, max_depth, max_alloc);

    clock_t t0 = clock();
    if (msgpack_read_object(&reader, &obj) != 0) {
        *out_result = -1;
        *out_ms = (long)((clock() - t0) * 1000 / CLOCKS_PER_SEC);
        return 0;
    }
    if (msgpack_serializer_init(&serializer, len * 2) != 0) {
        msgpack_object_free(&obj);
        *out_result = -1;
        *out_ms = (long)((clock() - t0) * 1000 / CLOCKS_PER_SEC);
        return 0;
    }
    if (msgpack_serialize(&serializer, &obj) != 0) {
        msgpack_object_free(&obj);
        msgpack_serializer_free(&serializer);
        *out_result = -1;
        *out_ms = (long)((clock() - t0) * 1000 / CLOCKS_PER_SEC);
        return 0;
    }
    msgpack_object_free(&obj);

    /* Second decode (no limits) to verify re-encoded bytes */
    msgpack_reader reader2;
    msgpack_reader_init(&reader2, serializer.buffer.data, serializer.buffer.length);
    msgpack_object obj2 = { 0 };
    if (msgpack_read_object(&reader2, &obj2) != 0) {
        msgpack_serializer_free(&serializer);
        *out_result = -1;
        *out_ms = (long)((clock() - t0) * 1000 / CLOCKS_PER_SEC);
        return 0;
    }
    msgpack_object_free(&obj2);
    msgpack_serializer_free(&serializer);

    *out_result = 0;
    *out_ms = (long)((clock() - t0) * 1000 / CLOCKS_PER_SEC);
    return 0;
}

int main(int argc, char **argv) {
    const char *path = NULL;
    size_t max_depth = 0;
    size_t max_alloc = 0;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--max-depth") == 0 && i + 1 < argc) {
            max_depth = (size_t)atol(argv[++i]);
        } else if (strcmp(argv[i], "--max-alloc") == 0 && i + 1 < argc) {
            max_alloc = (size_t)atol(argv[++i]);
        } else if (argv[i][0] != '-') {
            path = argv[i];
        }
    }
    if (path == NULL) {
        fprintf(stderr, "usage: load_verify <file> [--max-depth N] [--max-alloc N]\n");
        return 2;
    }

    FILE *f = fopen(path, "rb");
    if (!f) {
        fprintf(stderr, "load_verify: cannot open %s\n", path);
        return 2;
    }
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz <= 0 || sz > 256 * 1024 * 1024) {
        fclose(f);
        fprintf(stderr, "load_verify: invalid file size\n");
        return 2;
    }
    unsigned char *data = malloc((size_t)sz);
    if (!data) {
        fclose(f);
        return 2;
    }
    if (fread(data, 1, (size_t)sz, f) != (size_t)sz) {
        free(data);
        fclose(f);
        return 2;
    }
    fclose(f);

    int result = -1;
    long ms = 0;
    decode_encode_verify(data, (size_t)sz, max_depth, max_alloc, &result, &ms);
    free(data);

    /* Auditable one-line log: size_bytes max_depth max_alloc result time_ms */
    printf("%ld\t%zu\t%zu\t%s\t%ld\n",
           sz, max_depth, max_alloc, result == 0 ? "ok" : "fail", ms);
    return result == 0 ? 0 : 1;
}
