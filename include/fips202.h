/*
 * Minimal SHA3/SHAKE interface used by project code.
 * This header is intentionally small and only exposes the functions
 * required by wrappers and tunnel key derivation paths.
 */
#ifndef MLKEM_FIPS202_H
#define MLKEM_FIPS202_H

#include <stddef.h>
#include <stdint.h>

#define SHA3_256_RATE 136
#define SHA3_512_RATE 72
#define SHAKE128_RATE 168
#define SHAKE256_RATE 136

void shake128_absorb(uint64_t *s, const uint8_t *in, size_t inlen);
void shake128_squeeze(uint8_t *out, size_t outlen, uint64_t *s);
void shake256_absorb(uint64_t *s, const uint8_t *in, size_t inlen);
void shake256_squeeze(uint8_t *out, size_t outlen, uint64_t *s);

void sha3_256(uint8_t *h, const uint8_t *in, size_t inlen);
void sha3_512(uint8_t *h, const uint8_t *in, size_t inlen);

void shake128(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen);
void shake256(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen);

#endif
