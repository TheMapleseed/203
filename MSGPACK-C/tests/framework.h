#ifndef MSGPACK_TEST_FRAMEWORK_H
#define MSGPACK_TEST_FRAMEWORK_H

#include <stddef.h>
#include <stdint.h>

/* Test function type. Use ASSERT_* macros inside; first failure longjmps out. */
typedef void (*msgpack_test_fn)(void);

/* Register a test (name, function). Call from suite init. */
void msgpack_test_register(const char *name, msgpack_test_fn fn);

/* Run all registered tests. Returns number of failures. */
int msgpack_test_run_all(void);

/* Run all registered tests with optional verbose (print each test name). */
int msgpack_test_run_all_verbose(int verbose);

/* Assertion failure: report and longjmp out of current test. */
void msgpack_test_fail(const char *file, int line, const char *msg);

/* Variadic for formatted message (e.g. "expected %d got %d"). */
void msgpack_test_failf(const char *file, int line, const char *fmt, ...);

#define ASSERT_TRUE(cond) do { \
    if (!(cond)) msgpack_test_fail(__FILE__, __LINE__, "assert failed: " #cond); \
} while (0)

#define ASSERT_FALSE(cond) do { \
    if (cond) msgpack_test_fail(__FILE__, __LINE__, "assert false: " #cond); \
} while (0)

#define ASSERT_EQ_INT(expected, actual) do { \
    int _e = (expected), _a = (actual); \
    if (_e != _a) msgpack_test_failf(__FILE__, __LINE__, "expected %d got %d", _e, _a); \
} while (0)

#define ASSERT_EQ_SIZE(expected, actual) do { \
    size_t _e = (expected), _a = (actual); \
    if (_e != _a) msgpack_test_failf(__FILE__, __LINE__, "size %zu != %zu", _e, _a); \
} while (0)

#define ASSERT_NONNULL(p) do { \
    if ((p) == NULL) msgpack_test_fail(__FILE__, __LINE__, "expected non-NULL"); \
} while (0)

#define ASSERT_NULL(p) do { \
    if ((p) != NULL) msgpack_test_fail(__FILE__, __LINE__, "expected NULL"); \
} while (0)

#define ASSERT_EQ_PTR(a, b) do { \
    if ((void *)(a) != (void *)(b)) msgpack_test_fail(__FILE__, __LINE__, "ptr mismatch"); \
} while (0)

#endif
