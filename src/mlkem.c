#include "../include/mlkem.h"
#include "../include/fips202.h"
#include "../include/randombytes.h"
#include "../vendor/PQClean/crypto_kem/ml-kem-768/clean/kem.h"
#include <string.h>

static void derive_keypair_coins(uint8_t out[64], const uint8_t seed[32]) {
    shake256(out, 64, seed, 32);
}

static int fill_random(uint8_t *buf, size_t len) {
    return PQCLEAN_randombytes(buf, len) == 0 ? 0 : -1;
}

static void secure_zero(void *p, size_t n) {
    volatile uint8_t *q = (volatile uint8_t *)p;
    while (n--) *q++ = 0;
}

void mlkem768_keygen(uint8_t *ek, uint8_t *dk, const uint8_t *seed) {
    if (ek == NULL || dk == NULL || seed == NULL) return;
    uint8_t coins[64];
    derive_keypair_coins(coins, seed);
    PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair_derand(ek, dk, coins);
}

void mlkem768_encaps(uint8_t *c, uint8_t *ss, const uint8_t *ek, const uint8_t *m) {
    if (c == NULL || ss == NULL || ek == NULL || m == NULL) return;
    PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc_derand(c, ss, ek, m);
}

void mlkem768_decaps(uint8_t *ss, const uint8_t *c, const uint8_t *dk) {
    if (ss == NULL || c == NULL || dk == NULL) return;
    PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec(ss, c, dk);
}

int mlkem768_keygen_random(uint8_t *ek, uint8_t *dk) {
    uint8_t seed[32];
    if (ek == NULL || dk == NULL) return -1;
    if (fill_random(seed, sizeof(seed)) != 0) return -1;
    mlkem768_keygen(ek, dk, seed);
    secure_zero(seed, sizeof(seed));
    return 0;
}

int mlkem768_encaps_random(uint8_t *c, uint8_t *ss, const uint8_t *ek) {
    uint8_t m[32];
    if (c == NULL || ss == NULL || ek == NULL) return -1;
    if (fill_random(m, sizeof(m)) != 0) return -1;
    mlkem768_encaps(c, ss, ek, m);
    secure_zero(m, sizeof(m));
    return 0;
}
