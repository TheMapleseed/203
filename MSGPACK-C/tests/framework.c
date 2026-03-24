#include "framework.h"
#include <setjmp.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_TESTS 512

typedef struct {
    const char *name;
    msgpack_test_fn fn;
} registered_test;

static registered_test s_tests[MAX_TESTS];
static size_t s_count = 0;
static jmp_buf s_jmp;
static int s_in_test = 0;

void msgpack_test_register(const char *name, msgpack_test_fn fn) {
    if (s_count >= MAX_TESTS) {
        fprintf(stderr, "framework: too many tests\n");
        abort();
    }
    s_tests[s_count].name = name;
    s_tests[s_count].fn = fn;
    s_count++;
}

void msgpack_test_fail(const char *file, int line, const char *msg) {
    fprintf(stderr, "  FAIL %s:%d: %s\n", file, line, msg);
    if (s_in_test) longjmp(s_jmp, 1);
    abort();
}

void msgpack_test_failf(const char *file, int line, const char *fmt, ...) {
    char buf[256];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    fprintf(stderr, "  FAIL %s:%d: %s\n", file, line, buf);
    if (s_in_test) longjmp(s_jmp, 1);
    abort();
}

static int run_one(const char *name, msgpack_test_fn fn, int verbose) {
    if (verbose) printf("  %s ... ", name);
    s_in_test = 1;
    if (setjmp(s_jmp) != 0) {
        s_in_test = 0;
        if (verbose) printf("FAIL\n");
        return 1;
    }
    fn();
    s_in_test = 0;
    if (verbose) printf("ok\n");
    return 0;
}

int msgpack_test_run_all(void) {
    return msgpack_test_run_all_verbose(0);
}

int msgpack_test_run_all_verbose(int verbose) {
    int failed = 0;
    printf("Running %zu tests\n", s_count);
    for (size_t i = 0; i < s_count; i++) {
        failed += run_one(s_tests[i].name, s_tests[i].fn, verbose);
    }
    printf("\nResult: %zu passed, %d failed\n", s_count - (size_t)failed, failed);
    return failed;
}
