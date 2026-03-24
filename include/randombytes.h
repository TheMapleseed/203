/*
 * Project-local entropy hook.
 * Implementation lives in src/randombytes.c.
 * - PQCLEAN_randombytes(): status-returning API used by PQClean
 * - randombytes(): fail-closed wrapper (see src/randombytes.c)
 */
#ifndef RANDOMBYTES_H
#define RANDOMBYTES_H

#include <stddef.h>
#include <stdint.h>

int PQCLEAN_randombytes(uint8_t *out, size_t outlen);
void randombytes(uint8_t *out, size_t outlen);

#endif
