/*
 * Full end-to-end test runner.
 * Links all suites and runs them via the framework.
 */
#include "framework.h"
#include <stdio.h>
#include <string.h>

extern void suite_unit_register(void);
extern void suite_roundtrip_register(void);
extern void suite_limits_register(void);
extern void suite_security_register(void);

int main(int argc, char **argv) {
    (void)argc;
    (void)argv;
    int verbose = 0;
    if (argc >= 2 && strcmp(argv[1], "-v") == 0)
        verbose = 1;

    suite_unit_register();
    suite_roundtrip_register();
    suite_limits_register();
    suite_security_register();

    printf("=== msgpack-c full test suite ===\n\n");
    int failed = msgpack_test_run_all_verbose(verbose);
    printf("\n");
    return failed != 0 ? 1 : 0;
}
