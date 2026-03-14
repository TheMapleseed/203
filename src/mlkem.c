#include "../include/mlkem.h"
#include "../include/fips202.h"
#include "../include/poly.h"
#include "../include/ntt.h"
#include <string.h>

#if defined(_OPENMP)
#include <omp.h>
#endif

/* Secure zero: prevent compiler from optimizing away clearing of secrets.
 * Uses volatile writes so the compiler cannot remove them. */
static void secure_zero(void *buf, size_t len) {
    if (buf == NULL || len == 0) return;
    volatile unsigned char *p = (volatile unsigned char *)buf;
    while (len--) *p++ = 0;
}

static void derive_keygen_seeds(uint8_t *ek_seed, uint8_t *noise_seed, const uint8_t *seed) {
    uint8_t domain[MLKEM_SEED_SIZE + 1];
    sha3_256(ek_seed, seed, MLKEM_SEED_SIZE);
    domain[0] = 0x01;
    memcpy(domain + 1, seed, MLKEM_SEED_SIZE);
    sha3_256(noise_seed, domain, sizeof(domain));
}

void mlkem768_keygen(uint8_t *ek, uint8_t *dk, const uint8_t *seed) {
    if (ek == NULL || dk == NULL || seed == NULL) return;

    uint8_t ek_seed[MLKEM_SEED_SIZE];
    uint8_t noise_seed[MLKEM_NOISE_SEED_SIZE];
    uint8_t h[MLKEM_HASH_SIZE];
    uint8_t z[MLKEM_SEED_SIZE] = {0};

    derive_keygen_seeds(ek_seed, noise_seed, seed);
    sha3_256(h, ek_seed, MLKEM_SEED_SIZE);

    polyvec_768 sk, pk;
    poly e, u, v;

    polyvec_uniform_eta_768(&sk, noise_seed, 0, MLKEM_ETA1_768);
    polyvec_ntt_768(&sk);

    polyvec_uniform_eta_768(&pk, noise_seed, MLKEM_K768, MLKEM_ETA1_768);

    poly_getnoise_eta(&e, noise_seed, 2 * MLKEM_K768, MLKEM_ETA2);

    polyvec_invntt_768(&pk);

#pragma omp parallel for collapse(2) if(MLKEM_K768 * MLKEM_N > 256)
    for (size_t i = 0; i < MLKEM_K768; i++) {
        for (size_t j = 0; j < MLKEM_N; j++) {
            sk.vec[i].coeff[j] = (sk.vec[i].coeff[j] + e.coeff[j]) % MLKEM_Q;
        }
    }

    polyvec_pointwise_acc_mont_768(&u, &pk, &sk);
    poly_invntt(&u);
    poly_getnoise_eta(&v, noise_seed, 3 * MLKEM_K768, MLKEM_ETA2);

#pragma omp parallel for collapse(2) if(MLKEM_K768 * MLKEM_N > 256)
    for (size_t i = 0; i < MLKEM_K768; i++) {
        for (size_t j = 0; j < MLKEM_N; j++) {
            pk.vec[i].coeff[j] = (sk.vec[i].coeff[j] + v.coeff[j]) % MLKEM_Q;
        }
    }

#pragma omp parallel for if(MLKEM_N > 64)
    for (size_t i = 0; i < MLKEM_N; i++) {
        u.coeff[i] = (u.coeff[i] + v.coeff[i]) % MLKEM_Q;
    }

    polyvec_compress_768(ek, &pk, MLKEM_POLYVEC_D_KEY);
    memcpy(ek + MLKEM_POLYVECBYTES_768, h, MLKEM_SEED_SIZE);

    polyvec_compress_768(dk, &sk, MLKEM_POLYVEC_D_KEY);
    memcpy(dk + MLKEM_POLYVECBYTES_768, ek, MLKEM_POLYVECBYTES_768 + MLKEM_SEED_SIZE);
    memcpy(dk + 2 * MLKEM_POLYVECBYTES_768 + MLKEM_SEED_SIZE, h, MLKEM_HASH_SIZE);
    memcpy(dk + 2 * MLKEM_POLYVECBYTES_768 + MLKEM_SEED_SIZE + MLKEM_HASH_SIZE, z, MLKEM_SEED_SIZE);

    secure_zero(&sk, sizeof(sk));
    secure_zero(&pk, sizeof(pk));
    secure_zero(&e, sizeof(e));
    secure_zero(&u, sizeof(u));
    secure_zero(&v, sizeof(v));
    secure_zero(ek_seed, sizeof(ek_seed));
    secure_zero(noise_seed, sizeof(noise_seed));
}

void mlkem768_encaps(uint8_t *c, uint8_t *ss, const uint8_t *ek, const uint8_t *m) {
    if (c == NULL || ss == NULL || ek == NULL || m == NULL) return;
    uint8_t ek_input[MLKEM_SEED_SIZE + 32];
    uint8_t dh[MLKEM_HASH_SIZE];
    uint8_t h[MLKEM_HASH_SIZE];
    uint8_t m_noised[MLKEM_SEED_SIZE];

    memcpy(ek_input, m, 32);
    memcpy(ek_input + 32, ek + MLKEM_POLYVECBYTES_768, MLKEM_SEED_SIZE);
    shake256(m_noised, MLKEM_SEED_SIZE, ek_input, sizeof(ek_input));

    polyvec_768 pk;
    uint8_t seed[MLKEM_SEED_SIZE];
    polyvec_decompress_768(&pk, ek, MLKEM_POLYVEC_D_KEY);
    memcpy(seed, ek + MLKEM_POLYVECBYTES_768, MLKEM_SEED_SIZE);

    sha3_256(h, ek, MLKEM_768_EK_SIZE);

    polyvec_768 v1;
    poly e1, e2, u, k;

    polyvec_uniform_eta_768(&v1, m_noised, 0, MLKEM_ETA1_768);
    poly_getnoise_eta(&e1, m_noised, MLKEM_K768, MLKEM_ETA2);

    polyvec_ntt_768(&v1);
    polyvec_pointwise_acc_mont_768(&u, &pk, &v1);
    poly_invntt(&u);

    for (size_t i = 0; i < MLKEM_K768; i++) {
#pragma omp parallel for if(MLKEM_N > 64)
        for (size_t j = 0; j < MLKEM_N; j++) {
            u.coeff[j] = u.coeff[j] + ((poly *)&e1)[i].coeff[j];
            if (u.coeff[j] >= MLKEM_Q) u.coeff[j] -= MLKEM_Q;
        }
    }

    poly_getnoise_eta(&e2, m_noised, 2 * MLKEM_K768, MLKEM_ETA2);
    poly_uniform_eta(&k, m_noised, 3 * MLKEM_K768, MLKEM_ETA2);

#pragma omp parallel for collapse(2) if(MLKEM_K768 * MLKEM_N > 256)
    for (size_t i = 0; i < MLKEM_K768; i++) {
        for (size_t j = 0; j < MLKEM_N; j++) {
            v1.vec[i].coeff[j] = (v1.vec[i].coeff[j] + k.coeff[j]) % MLKEM_Q;
        }
    }

#pragma omp parallel for if(MLKEM_N > 64)
    for (size_t i = 0; i < MLKEM_N; i++) {
        u.coeff[i] = (u.coeff[i] + e2.coeff[i]) % MLKEM_Q;
    }

    poly_frommsg(&k, m);
#pragma omp parallel for if(MLKEM_N > 64)
    for (size_t i = 0; i < MLKEM_N; i++) {
        u.coeff[i] = (u.coeff[i] + k.coeff[i]) % MLKEM_Q;
    }

    uint8_t input[MLKEM_SEED_SIZE + MLKEM_HASH_SIZE + MLKEM_K768 * MLKEM_POLY_SIZE];
    memcpy(input, seed, MLKEM_SEED_SIZE);
    memcpy(input + MLKEM_SEED_SIZE, h, MLKEM_HASH_SIZE);
    polyvec_compress_768(input + MLKEM_SEED_SIZE + MLKEM_HASH_SIZE, &v1, MLKEM_DU768);
    sha3_256(dh, input, sizeof(input));

    uint8_t input2[MLKEM_SEED_SIZE + MLKEM_HASH_SIZE + MLKEM_POLY_SIZE];
    memcpy(input2, m_noised, MLKEM_SEED_SIZE);
    memcpy(input2 + MLKEM_SEED_SIZE, dh, MLKEM_HASH_SIZE);
    poly_compress(input2 + MLKEM_SEED_SIZE + MLKEM_HASH_SIZE, &u, MLKEM_DV768);
    sha3_256(ss, input2, sizeof(input2));

    polyvec_compress_768(c, &v1, MLKEM_DU768);
    poly_compress(c + MLKEM_K768 * MLKEM_DU768 * 32 / 8, &u, MLKEM_DV768);

    secure_zero(&pk, sizeof(pk));
    secure_zero(&v1, sizeof(v1));
    secure_zero(&e1, sizeof(e1));
    secure_zero(&e2, sizeof(e2));
    secure_zero(&u, sizeof(u));
    secure_zero(&k, sizeof(k));
}

void mlkem768_decaps(uint8_t *ss, const uint8_t *c, const uint8_t *dk) {
    if (ss == NULL || c == NULL || dk == NULL) return;
    uint8_t dh[MLKEM_HASH_SIZE];
    uint8_t h[MLKEM_HASH_SIZE];
    uint8_t m_noised[MLKEM_SEED_SIZE];
    uint8_t m_check[MLKEM_SEED_SIZE];
    uint8_t cm[MLKEM_HASH_SIZE];

    polyvec_768 sk, pk, v1;
    poly u, v, t;

    polyvec_decompress_768(&sk, dk, MLKEM_POLYVEC_D_KEY);
    memcpy(&pk, dk + MLKEM_POLYVECBYTES_768, sizeof(pk));
    memcpy(h, dk + 2 * MLKEM_POLYVECBYTES_768 + MLKEM_SEED_SIZE, MLKEM_HASH_SIZE);
    memcpy(m_check, dk + 2 * MLKEM_POLYVECBYTES_768 + MLKEM_SEED_SIZE + MLKEM_HASH_SIZE, MLKEM_SEED_SIZE);

    polyvec_decompress_768(&v1, c, MLKEM_DU768);
    poly_decompress(&u, c + MLKEM_K768 * MLKEM_DU768 * 32 / 8, MLKEM_DV768);

    polyvec_ntt_768(&v1);

    secure_zero(&t, sizeof(t));
    for (size_t i = 0; i < MLKEM_K768; i++) {
        poly_pointwise_mont(&t, &sk.vec[i], &v1.vec[i]);
#pragma omp parallel for if(MLKEM_N > 64)
        for (size_t j = 0; j < MLKEM_N; j++) {
            u.coeff[j] = u.coeff[j] + t.coeff[j];
            if (u.coeff[j] >= MLKEM_Q) u.coeff[j] -= MLKEM_Q;
        }
    }
    poly_invntt(&u);

    for (size_t i = 0; i < MLKEM_K768; i++) {
#pragma omp parallel for if(MLKEM_N > 64)
        for (size_t j = 0; j < MLKEM_N; j++) {
            u.coeff[j] = (u.coeff[j] + sk.vec[i].coeff[j]) % MLKEM_Q;
        }
    }

    poly_csubq(&u);

#pragma omp parallel for if(MLKEM_N > 64)
    for (size_t i = 0; i < MLKEM_N; i++) {
        v.coeff[i] = u.coeff[i];
    }

    poly_tomsg(cm, &v);

    uint8_t input[MLKEM_SEED_SIZE + MLKEM_HASH_SIZE + MLKEM_K768 * MLKEM_POLY_SIZE];
    memcpy(input, c + MLKEM_K768 * MLKEM_DU768 * 32 / 8, MLKEM_SEED_SIZE);
    memcpy(input + MLKEM_SEED_SIZE, h, MLKEM_HASH_SIZE);
    polyvec_compress_768(input + MLKEM_SEED_SIZE + MLKEM_HASH_SIZE, &v1, MLKEM_DU768);
    sha3_256(dh, input, sizeof(input));

    uint8_t input2[MLKEM_SEED_SIZE + MLKEM_HASH_SIZE + MLKEM_POLY_SIZE];
    memcpy(input2, m_check, MLKEM_SEED_SIZE);
    memcpy(input2 + MLKEM_SEED_SIZE, dh, MLKEM_HASH_SIZE);
    poly_compress(input2 + MLKEM_SEED_SIZE + MLKEM_HASH_SIZE, &v, MLKEM_DV768);

    for (size_t i = 0; i < MLKEM_SEED_SIZE; i++) {
        m_noised[i] = m_check[i] ^ cm[i];
    }

    uint8_t input3[MLKEM_SEED_SIZE + 32];
    memcpy(input3, m_noised, MLKEM_SEED_SIZE);
    memcpy(input3 + MLKEM_SEED_SIZE, dk + MLKEM_POLYVECBYTES_768 + MLKEM_POLYVECBYTES_768, MLKEM_SEED_SIZE);
    shake256(input2, MLKEM_SEED_SIZE, input3, sizeof(input3));

    uint8_t input4[MLKEM_SEED_SIZE + MLKEM_HASH_SIZE + MLKEM_K768 * MLKEM_POLY_SIZE];
    memcpy(input4, input2, MLKEM_SEED_SIZE);
    memcpy(input4 + MLKEM_SEED_SIZE, h, MLKEM_HASH_SIZE);
    polyvec_compress_768(input4 + MLKEM_SEED_SIZE + MLKEM_HASH_SIZE, &v1, MLKEM_DU768);
    sha3_256(dh, input4, sizeof(input4));

    uint8_t input5[MLKEM_SEED_SIZE + MLKEM_HASH_SIZE + MLKEM_POLY_SIZE];
    memcpy(input5, input2, MLKEM_SEED_SIZE);
    memcpy(input5 + MLKEM_SEED_SIZE, dh, MLKEM_HASH_SIZE);
    poly_compress(input5 + MLKEM_SEED_SIZE + MLKEM_HASH_SIZE, &v, MLKEM_DV768);
    sha3_256(ss, input5, sizeof(input5));

    secure_zero(&sk, sizeof(sk));
    secure_zero(&pk, sizeof(pk));
    secure_zero(&v1, sizeof(v1));
    secure_zero(&u, sizeof(u));
    secure_zero(&v, sizeof(v));
}

void mlkem512_keygen(uint8_t *ek, uint8_t *dk, const uint8_t *seed) {
    if (ek == NULL || dk == NULL || seed == NULL) return;

    uint8_t ek_seed[MLKEM_SEED_SIZE];
    uint8_t noise_seed[MLKEM_NOISE_SEED_SIZE];
    uint8_t h[MLKEM_HASH_SIZE];
    uint8_t z[MLKEM_SEED_SIZE] = {0};

    derive_keygen_seeds(ek_seed, noise_seed, seed);
    sha3_256(h, ek_seed, MLKEM_SEED_SIZE);

    polyvec_512 sk, pk;
    poly e, u, v;

    polyvec_uniform_eta_512(&sk, noise_seed, 0, MLKEM_ETA1_512);
    polyvec_ntt_512(&sk);

    polyvec_uniform_eta_512(&pk, noise_seed, MLKEM_K512, MLKEM_ETA1_512);

    poly_getnoise_eta(&e, noise_seed, 2 * MLKEM_K512, MLKEM_ETA2);

    polyvec_invntt_512(&pk);

#pragma omp parallel for collapse(2) if(MLKEM_K512 * MLKEM_N > 256)
    for (size_t i = 0; i < MLKEM_K512; i++) {
        for (size_t j = 0; j < MLKEM_N; j++) {
            sk.vec[i].coeff[j] = (sk.vec[i].coeff[j] + e.coeff[j]) % MLKEM_Q;
        }
    }

    polyvec_pointwise_acc_mont(&u, &pk, &sk);
    poly_invntt(&u);
    poly_getnoise_eta(&v, noise_seed, 3 * MLKEM_K512, MLKEM_ETA2);

#pragma omp parallel for collapse(2) if(MLKEM_K512 * MLKEM_N > 256)
    for (size_t i = 0; i < MLKEM_K512; i++) {
        for (size_t j = 0; j < MLKEM_N; j++) {
            pk.vec[i].coeff[j] = (sk.vec[i].coeff[j] + v.coeff[j]) % MLKEM_Q;
        }
    }

#pragma omp parallel for if(MLKEM_N > 64)
    for (size_t i = 0; i < MLKEM_N; i++) {
        u.coeff[i] = (u.coeff[i] + v.coeff[i]) % MLKEM_Q;
    }

    polyvec_compress_512(ek, &pk, MLKEM_POLYVEC_D_KEY);
    memcpy(ek + MLKEM_POLYVECBYTES_512, h, MLKEM_SEED_SIZE);

    polyvec_compress_512(dk, &sk, MLKEM_POLYVEC_D_KEY);
    memcpy(dk + MLKEM_POLYVECBYTES_512, ek, MLKEM_POLYVECBYTES_512 + MLKEM_SEED_SIZE);
    memcpy(dk + 2 * MLKEM_POLYVECBYTES_512 + MLKEM_SEED_SIZE, h, MLKEM_HASH_SIZE);
    memcpy(dk + 2 * MLKEM_POLYVECBYTES_512 + MLKEM_SEED_SIZE + MLKEM_HASH_SIZE, z, MLKEM_SEED_SIZE);

    secure_zero(&sk, sizeof(sk));
    secure_zero(&pk, sizeof(pk));
    secure_zero(&e, sizeof(e));
    secure_zero(&u, sizeof(u));
    secure_zero(&v, sizeof(v));
    secure_zero(ek_seed, sizeof(ek_seed));
    secure_zero(noise_seed, sizeof(noise_seed));
}

void mlkem512_encaps(uint8_t *c, uint8_t *ss, const uint8_t *ek, const uint8_t *m) {
    if (c == NULL || ss == NULL || ek == NULL || m == NULL) return;
    uint8_t ek_input[MLKEM_SEED_SIZE + 32];
    uint8_t dh[MLKEM_HASH_SIZE];
    uint8_t h[MLKEM_HASH_SIZE];
    uint8_t m_noised[MLKEM_SEED_SIZE];

    memcpy(ek_input, m, 32);
    memcpy(ek_input + 32, ek + MLKEM_POLYVECBYTES_512, MLKEM_SEED_SIZE);
    shake256(m_noised, MLKEM_SEED_SIZE, ek_input, sizeof(ek_input));

    polyvec_512 pk;
    uint8_t seed[MLKEM_SEED_SIZE];
    polyvec_decompress_512(&pk, ek, MLKEM_POLYVEC_D_KEY);
    memcpy(seed, ek + MLKEM_POLYVECBYTES_512, MLKEM_SEED_SIZE);

    sha3_256(h, ek, MLKEM_512_EK_SIZE);

    polyvec_512 v1;
    poly e1, e2, u, k;

    polyvec_uniform_eta_512(&v1, m_noised, 0, MLKEM_ETA1_512);
    poly_getnoise_eta(&e1, m_noised, MLKEM_K512, MLKEM_ETA2);

    polyvec_ntt_512(&v1);
    polyvec_pointwise_acc_mont(&u, &pk, &v1);
    poly_invntt(&u);

    for (size_t i = 0; i < MLKEM_K512; i++) {
#pragma omp parallel for if(MLKEM_N > 64)
        for (size_t j = 0; j < MLKEM_N; j++) {
            u.coeff[j] = u.coeff[j] + ((poly *)&e1)[i].coeff[j];
            if (u.coeff[j] >= MLKEM_Q) u.coeff[j] -= MLKEM_Q;
        }
    }

    poly_getnoise_eta(&e2, m_noised, 2 * MLKEM_K512, MLKEM_ETA2);
    poly_uniform_eta(&k, m_noised, 3 * MLKEM_K512, MLKEM_ETA2);

#pragma omp parallel for collapse(2) if(MLKEM_K512 * MLKEM_N > 256)
    for (size_t i = 0; i < MLKEM_K512; i++) {
        for (size_t j = 0; j < MLKEM_N; j++) {
            v1.vec[i].coeff[j] = (v1.vec[i].coeff[j] + k.coeff[j]) % MLKEM_Q;
        }
    }

#pragma omp parallel for if(MLKEM_N > 64)
    for (size_t i = 0; i < MLKEM_N; i++) {
        u.coeff[i] = (u.coeff[i] + e2.coeff[i]) % MLKEM_Q;
    }

    poly_frommsg(&k, m);
#pragma omp parallel for if(MLKEM_N > 64)
    for (size_t i = 0; i < MLKEM_N; i++) {
        u.coeff[i] = (u.coeff[i] + k.coeff[i]) % MLKEM_Q;
    }

    uint8_t input[MLKEM_SEED_SIZE + MLKEM_HASH_SIZE + MLKEM_K512 * MLKEM_POLY_SIZE];
    memcpy(input, seed, MLKEM_SEED_SIZE);
    memcpy(input + MLKEM_SEED_SIZE, h, MLKEM_HASH_SIZE);
    polyvec_compress_512(input + MLKEM_SEED_SIZE + MLKEM_HASH_SIZE, &v1, MLKEM_DU512);
    sha3_256(dh, input, sizeof(input));

    uint8_t input2[MLKEM_SEED_SIZE + MLKEM_HASH_SIZE + MLKEM_POLY_SIZE];
    memcpy(input2, m_noised, MLKEM_SEED_SIZE);
    memcpy(input2 + MLKEM_SEED_SIZE, dh, MLKEM_HASH_SIZE);
    poly_compress(input2 + MLKEM_SEED_SIZE + MLKEM_HASH_SIZE, &u, MLKEM_DV512);
    sha3_256(ss, input2, sizeof(input2));

    polyvec_compress_512(c, &v1, MLKEM_DU512);
    poly_compress(c + MLKEM_K512 * MLKEM_DU512 * 32 / 8, &u, MLKEM_DV512);

    secure_zero(&pk, sizeof(pk));
    secure_zero(&v1, sizeof(v1));
    secure_zero(&e1, sizeof(e1));
    secure_zero(&e2, sizeof(e2));
    secure_zero(&u, sizeof(u));
    secure_zero(&k, sizeof(k));
}

void mlkem512_decaps(uint8_t *ss, const uint8_t *c, const uint8_t *dk) {
    if (ss == NULL || c == NULL || dk == NULL) return;
    uint8_t dh[MLKEM_HASH_SIZE];
    uint8_t h[MLKEM_HASH_SIZE];
    uint8_t m_noised[MLKEM_SEED_SIZE];
    uint8_t m_check[MLKEM_SEED_SIZE];
    uint8_t cm[MLKEM_HASH_SIZE];

    polyvec_512 sk, pk, v1;
    poly u, v, t;

    polyvec_decompress_512(&sk, dk, MLKEM_POLYVEC_D_KEY);
    memcpy(&pk, dk + MLKEM_POLYVECBYTES_512, sizeof(pk));
    memcpy(h, dk + 2 * MLKEM_POLYVECBYTES_512 + MLKEM_SEED_SIZE, MLKEM_HASH_SIZE);
    memcpy(m_check, dk + 2 * MLKEM_POLYVECBYTES_512 + MLKEM_SEED_SIZE + MLKEM_HASH_SIZE, MLKEM_SEED_SIZE);

    polyvec_decompress_512(&v1, c, MLKEM_DU512);
    poly_decompress(&u, c + MLKEM_K512 * MLKEM_DU512 * 32 / 8, MLKEM_DV512);

    polyvec_ntt_512(&v1);

    secure_zero(&t, sizeof(t));
    for (size_t i = 0; i < MLKEM_K512; i++) {
        poly_pointwise_mont(&t, &sk.vec[i], &v1.vec[i]);
#pragma omp parallel for if(MLKEM_N > 64)
        for (size_t j = 0; j < MLKEM_N; j++) {
            u.coeff[j] = u.coeff[j] + t.coeff[j];
            if (u.coeff[j] >= MLKEM_Q) u.coeff[j] -= MLKEM_Q;
        }
    }
    poly_invntt(&u);

    for (size_t i = 0; i < MLKEM_K512; i++) {
#pragma omp parallel for if(MLKEM_N > 64)
        for (size_t j = 0; j < MLKEM_N; j++) {
            u.coeff[j] = (u.coeff[j] + sk.vec[i].coeff[j]) % MLKEM_Q;
        }
    }

    poly_csubq(&u);

#pragma omp parallel for if(MLKEM_N > 64)
    for (size_t i = 0; i < MLKEM_N; i++) {
        v.coeff[i] = u.coeff[i];
    }

    poly_tomsg(cm, &v);

    uint8_t input[MLKEM_SEED_SIZE + MLKEM_HASH_SIZE + MLKEM_K512 * MLKEM_POLY_SIZE];
    memcpy(input, c + MLKEM_K512 * MLKEM_DU512 * 32 / 8, MLKEM_SEED_SIZE);
    memcpy(input + MLKEM_SEED_SIZE, h, MLKEM_HASH_SIZE);
    polyvec_compress_512(input + MLKEM_SEED_SIZE + MLKEM_HASH_SIZE, &v1, MLKEM_DU512);
    sha3_256(dh, input, sizeof(input));

    uint8_t input2[MLKEM_SEED_SIZE + MLKEM_HASH_SIZE + MLKEM_POLY_SIZE];
    memcpy(input2, m_check, MLKEM_SEED_SIZE);
    memcpy(input2 + MLKEM_SEED_SIZE, dh, MLKEM_HASH_SIZE);
    poly_compress(input2 + MLKEM_SEED_SIZE + MLKEM_HASH_SIZE, &v, MLKEM_DV512);

    for (size_t i = 0; i < MLKEM_SEED_SIZE; i++) {
        m_noised[i] = m_check[i] ^ cm[i];
    }

    uint8_t input3[MLKEM_SEED_SIZE + 32];
    memcpy(input3, m_noised, MLKEM_SEED_SIZE);
    memcpy(input3 + MLKEM_SEED_SIZE, dk + MLKEM_POLYVECBYTES_512 + MLKEM_POLYVECBYTES_512, MLKEM_SEED_SIZE);
    shake256(input2, MLKEM_SEED_SIZE, input3, sizeof(input3));

    uint8_t input4[MLKEM_SEED_SIZE + MLKEM_HASH_SIZE + MLKEM_K512 * MLKEM_POLY_SIZE];
    memcpy(input4, input2, MLKEM_SEED_SIZE);
    memcpy(input4 + MLKEM_SEED_SIZE, h, MLKEM_HASH_SIZE);
    polyvec_compress_512(input4 + MLKEM_SEED_SIZE + MLKEM_HASH_SIZE, &v1, MLKEM_DU512);
    sha3_256(dh, input4, sizeof(input4));

    uint8_t input5[MLKEM_SEED_SIZE + MLKEM_HASH_SIZE + MLKEM_POLY_SIZE];
    memcpy(input5, input2, MLKEM_SEED_SIZE);
    memcpy(input5 + MLKEM_SEED_SIZE, dh, MLKEM_HASH_SIZE);
    poly_compress(input5 + MLKEM_SEED_SIZE + MLKEM_HASH_SIZE, &v, MLKEM_DV512);
    sha3_256(ss, input5, sizeof(input5));

    secure_zero(&sk, sizeof(sk));
    secure_zero(&pk, sizeof(pk));
    secure_zero(&v1, sizeof(v1));
    secure_zero(&u, sizeof(u));
    secure_zero(&v, sizeof(v));
}

void mlkem1024_keygen(uint8_t *ek, uint8_t *dk, const uint8_t *seed) {
    if (ek == NULL || dk == NULL || seed == NULL) return;

    uint8_t ek_seed[MLKEM_SEED_SIZE];
    uint8_t noise_seed[MLKEM_NOISE_SEED_SIZE];
    uint8_t h[MLKEM_HASH_SIZE];
    uint8_t z[MLKEM_SEED_SIZE] = {0};

    derive_keygen_seeds(ek_seed, noise_seed, seed);
    sha3_256(h, ek_seed, MLKEM_SEED_SIZE);

    polyvec_1024 sk, pk;
    poly e, u, v;

    polyvec_uniform_eta_1024(&sk, noise_seed, 0, MLKEM_ETA1_1024);
    polyvec_ntt_1024(&sk);

    polyvec_uniform_eta_1024(&pk, noise_seed, MLKEM_K1024, MLKEM_ETA1_1024);

    poly_getnoise_eta(&e, noise_seed, 2 * MLKEM_K1024, MLKEM_ETA2);

    polyvec_invntt_1024(&pk);

#pragma omp parallel for collapse(2) if(MLKEM_K1024 * MLKEM_N > 256)
    for (size_t i = 0; i < MLKEM_K1024; i++) {
        for (size_t j = 0; j < MLKEM_N; j++) {
            sk.vec[i].coeff[j] = (sk.vec[i].coeff[j] + e.coeff[j]) % MLKEM_Q;
        }
    }

    polyvec_pointwise_acc_mont_1024(&u, &pk, &sk);
    poly_invntt(&u);
    poly_getnoise_eta(&v, noise_seed, 3 * MLKEM_K1024, MLKEM_ETA2);

#pragma omp parallel for collapse(2) if(MLKEM_K1024 * MLKEM_N > 256)
    for (size_t i = 0; i < MLKEM_K1024; i++) {
        for (size_t j = 0; j < MLKEM_N; j++) {
            pk.vec[i].coeff[j] = (sk.vec[i].coeff[j] + v.coeff[j]) % MLKEM_Q;
        }
    }

#pragma omp parallel for if(MLKEM_N > 64)
    for (size_t i = 0; i < MLKEM_N; i++) {
        u.coeff[i] = (u.coeff[i] + v.coeff[i]) % MLKEM_Q;
    }

    polyvec_compress_1024(ek, &pk, MLKEM_POLYVEC_D_KEY);
    memcpy(ek + MLKEM_POLYVECBYTES_1024, h, MLKEM_SEED_SIZE);

    polyvec_compress_1024(dk, &sk, MLKEM_POLYVEC_D_KEY);
    memcpy(dk + MLKEM_POLYVECBYTES_1024, ek, MLKEM_POLYVECBYTES_1024 + MLKEM_SEED_SIZE);
    memcpy(dk + 2 * MLKEM_POLYVECBYTES_1024 + MLKEM_SEED_SIZE, h, MLKEM_HASH_SIZE);
    memcpy(dk + 2 * MLKEM_POLYVECBYTES_1024 + MLKEM_SEED_SIZE + MLKEM_HASH_SIZE, z, MLKEM_SEED_SIZE);

    secure_zero(&sk, sizeof(sk));
    secure_zero(&pk, sizeof(pk));
    secure_zero(&e, sizeof(e));
    secure_zero(&u, sizeof(u));
    secure_zero(&v, sizeof(v));
    secure_zero(ek_seed, sizeof(ek_seed));
    secure_zero(noise_seed, sizeof(noise_seed));
}

void mlkem1024_encaps(uint8_t *c, uint8_t *ss, const uint8_t *ek, const uint8_t *m) {
    if (c == NULL || ss == NULL || ek == NULL || m == NULL) return;
    uint8_t ek_input[MLKEM_SEED_SIZE + 32];
    uint8_t dh[MLKEM_HASH_SIZE];
    uint8_t h[MLKEM_HASH_SIZE];
    uint8_t m_noised[MLKEM_SEED_SIZE];

    memcpy(ek_input, m, 32);
    memcpy(ek_input + 32, ek + MLKEM_POLYVECBYTES_1024, MLKEM_SEED_SIZE);
    shake256(m_noised, MLKEM_SEED_SIZE, ek_input, sizeof(ek_input));

    polyvec_1024 pk;
    uint8_t seed[MLKEM_SEED_SIZE];
    polyvec_decompress_1024(&pk, ek, MLKEM_POLYVEC_D_KEY);
    memcpy(seed, ek + MLKEM_POLYVECBYTES_1024, MLKEM_SEED_SIZE);

    sha3_256(h, ek, MLKEM_1024_EK_SIZE);

    polyvec_1024 v1;
    poly e1, e2, u, k;

    polyvec_uniform_eta_1024(&v1, m_noised, 0, MLKEM_ETA1_1024);
    poly_getnoise_eta(&e1, m_noised, MLKEM_K1024, MLKEM_ETA2);

    polyvec_ntt_1024(&v1);
    polyvec_pointwise_acc_mont_1024(&u, &pk, &v1);
    poly_invntt(&u);

    for (size_t i = 0; i < MLKEM_K1024; i++) {
#pragma omp parallel for if(MLKEM_N > 64)
        for (size_t j = 0; j < MLKEM_N; j++) {
            u.coeff[j] = u.coeff[j] + ((poly *)&e1)[i].coeff[j];
            if (u.coeff[j] >= MLKEM_Q) u.coeff[j] -= MLKEM_Q;
        }
    }

    poly_getnoise_eta(&e2, m_noised, 2 * MLKEM_K1024, MLKEM_ETA2);
    poly_uniform_eta(&k, m_noised, 3 * MLKEM_K1024, MLKEM_ETA2);

#pragma omp parallel for collapse(2) if(MLKEM_K1024 * MLKEM_N > 256)
    for (size_t i = 0; i < MLKEM_K1024; i++) {
        for (size_t j = 0; j < MLKEM_N; j++) {
            v1.vec[i].coeff[j] = (v1.vec[i].coeff[j] + k.coeff[j]) % MLKEM_Q;
        }
    }

#pragma omp parallel for if(MLKEM_N > 64)
    for (size_t i = 0; i < MLKEM_N; i++) {
        u.coeff[i] = (u.coeff[i] + e2.coeff[i]) % MLKEM_Q;
    }

    poly_frommsg(&k, m);
#pragma omp parallel for if(MLKEM_N > 64)
    for (size_t i = 0; i < MLKEM_N; i++) {
        u.coeff[i] = (u.coeff[i] + k.coeff[i]) % MLKEM_Q;
    }

    uint8_t input[MLKEM_SEED_SIZE + MLKEM_HASH_SIZE + MLKEM_K1024 * MLKEM_POLY_SIZE];
    memcpy(input, seed, MLKEM_SEED_SIZE);
    memcpy(input + MLKEM_SEED_SIZE, h, MLKEM_HASH_SIZE);
    polyvec_compress_1024(input + MLKEM_SEED_SIZE + MLKEM_HASH_SIZE, &v1, MLKEM_DU1024);
    sha3_256(dh, input, sizeof(input));

    uint8_t input2[MLKEM_SEED_SIZE + MLKEM_HASH_SIZE + MLKEM_POLY_SIZE];
    memcpy(input2, m_noised, MLKEM_SEED_SIZE);
    memcpy(input2 + MLKEM_SEED_SIZE, dh, MLKEM_HASH_SIZE);
    poly_compress(input2 + MLKEM_SEED_SIZE + MLKEM_HASH_SIZE, &u, MLKEM_DV1024);
    sha3_256(ss, input2, sizeof(input2));

    polyvec_compress_1024(c, &v1, MLKEM_DU1024);
    poly_compress(c + MLKEM_K1024 * MLKEM_DU1024 * 32 / 8, &u, MLKEM_DV1024);

    secure_zero(&pk, sizeof(pk));
    secure_zero(&v1, sizeof(v1));
    secure_zero(&e1, sizeof(e1));
    secure_zero(&e2, sizeof(e2));
    secure_zero(&u, sizeof(u));
    secure_zero(&k, sizeof(k));
}

void mlkem1024_decaps(uint8_t *ss, const uint8_t *c, const uint8_t *dk) {
    if (ss == NULL || c == NULL || dk == NULL) return;
    uint8_t dh[MLKEM_HASH_SIZE];
    uint8_t h[MLKEM_HASH_SIZE];
    uint8_t m_noised[MLKEM_SEED_SIZE];
    uint8_t m_check[MLKEM_SEED_SIZE];
    uint8_t cm[MLKEM_HASH_SIZE];

    polyvec_1024 sk, pk, v1;
    poly u, v, t;

    polyvec_decompress_1024(&sk, dk, MLKEM_POLYVEC_D_KEY);
    memcpy(&pk, dk + MLKEM_POLYVECBYTES_1024, sizeof(pk));
    memcpy(h, dk + 2 * MLKEM_POLYVECBYTES_1024 + MLKEM_SEED_SIZE, MLKEM_HASH_SIZE);
    memcpy(m_check, dk + 2 * MLKEM_POLYVECBYTES_1024 + MLKEM_SEED_SIZE + MLKEM_HASH_SIZE, MLKEM_SEED_SIZE);

    polyvec_decompress_1024(&v1, c, MLKEM_DU1024);
    poly_decompress(&u, c + MLKEM_K1024 * MLKEM_DU1024 * 32 / 8, MLKEM_DV1024);

    polyvec_ntt_1024(&v1);

    secure_zero(&t, sizeof(t));
    for (size_t i = 0; i < MLKEM_K1024; i++) {
        poly_pointwise_mont(&t, &sk.vec[i], &v1.vec[i]);
#pragma omp parallel for if(MLKEM_N > 64)
        for (size_t j = 0; j < MLKEM_N; j++) {
            u.coeff[j] = u.coeff[j] + t.coeff[j];
            if (u.coeff[j] >= MLKEM_Q) u.coeff[j] -= MLKEM_Q;
        }
    }
    poly_invntt(&u);

    for (size_t i = 0; i < MLKEM_K1024; i++) {
#pragma omp parallel for if(MLKEM_N > 64)
        for (size_t j = 0; j < MLKEM_N; j++) {
            u.coeff[j] = (u.coeff[j] + sk.vec[i].coeff[j]) % MLKEM_Q;
        }
    }

    poly_csubq(&u);

#pragma omp parallel for if(MLKEM_N > 64)
    for (size_t i = 0; i < MLKEM_N; i++) {
        v.coeff[i] = u.coeff[i];
    }

    poly_tomsg(cm, &v);

    uint8_t input[MLKEM_SEED_SIZE + MLKEM_HASH_SIZE + MLKEM_K1024 * MLKEM_POLY_SIZE];
    memcpy(input, c + MLKEM_K1024 * MLKEM_DU1024 * 32 / 8, MLKEM_SEED_SIZE);
    memcpy(input + MLKEM_SEED_SIZE, h, MLKEM_HASH_SIZE);
    polyvec_compress_1024(input + MLKEM_SEED_SIZE + MLKEM_HASH_SIZE, &v1, MLKEM_DU1024);
    sha3_256(dh, input, sizeof(input));

    uint8_t input2[MLKEM_SEED_SIZE + MLKEM_HASH_SIZE + MLKEM_POLY_SIZE];
    memcpy(input2, m_check, MLKEM_SEED_SIZE);
    memcpy(input2 + MLKEM_SEED_SIZE, dh, MLKEM_HASH_SIZE);
    poly_compress(input2 + MLKEM_SEED_SIZE + MLKEM_HASH_SIZE, &v, MLKEM_DV1024);

    for (size_t i = 0; i < MLKEM_SEED_SIZE; i++) {
        m_noised[i] = m_check[i] ^ cm[i];
    }

    uint8_t input3[MLKEM_SEED_SIZE + 32];
    memcpy(input3, m_noised, MLKEM_SEED_SIZE);
    memcpy(input3 + MLKEM_SEED_SIZE, dk + MLKEM_POLYVECBYTES_1024 + MLKEM_POLYVECBYTES_1024, MLKEM_SEED_SIZE);
    shake256(input2, MLKEM_SEED_SIZE, input3, sizeof(input3));

    uint8_t input4[MLKEM_SEED_SIZE + MLKEM_HASH_SIZE + MLKEM_K1024 * MLKEM_POLY_SIZE];
    memcpy(input4, input2, MLKEM_SEED_SIZE);
    memcpy(input4 + MLKEM_SEED_SIZE, h, MLKEM_HASH_SIZE);
    polyvec_compress_1024(input4 + MLKEM_SEED_SIZE + MLKEM_HASH_SIZE, &v1, MLKEM_DU1024);
    sha3_256(dh, input4, sizeof(input4));

    uint8_t input5[MLKEM_SEED_SIZE + MLKEM_HASH_SIZE + MLKEM_POLY_SIZE];
    memcpy(input5, input2, MLKEM_SEED_SIZE);
    memcpy(input5 + MLKEM_SEED_SIZE, dh, MLKEM_HASH_SIZE);
    poly_compress(input5 + MLKEM_SEED_SIZE + MLKEM_HASH_SIZE, &v, MLKEM_DV1024);
    sha3_256(ss, input5, sizeof(input5));

    secure_zero(&sk, sizeof(sk));
    secure_zero(&pk, sizeof(pk));
    secure_zero(&v1, sizeof(v1));
    secure_zero(&u, sizeof(u));
    secure_zero(&v, sizeof(v));
}
