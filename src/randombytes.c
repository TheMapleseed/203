#include "../vendor/PQClean/common/randombytes.h"
#include <stdlib.h>
#include <stdio.h>

int PQCLEAN_randombytes(uint8_t *out, size_t outlen) {
    /*
     * Production entropy source shim for PQClean.
     * Returns 0 on full read, -1 on failure.
     */
    FILE *f = fopen("/dev/urandom", "rb");
    if (f == NULL) {
        return -1;
    }
    const size_t n = fread(out, 1, outlen, f);
    fclose(f);
    return n == outlen ? 0 : -1;
}

#ifdef randombytes
#undef randombytes
#endif
void randombytes(uint8_t *out, size_t outlen) {
    if (PQCLEAN_randombytes(out, outlen) != 0) {
        /*
         * Fail-closed wrapper: callers using legacy void API must not proceed
         * with potentially uninitialized entropy buffers.
         */
        fputs("fatal: randombytes entropy source failure\n", stderr);
        abort();
    }
}
