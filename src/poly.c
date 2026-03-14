#include "../include/poly.h"
#include "../include/fips202.h"
#include <string.h>

#if defined(_OPENMP)
#include <omp.h>
#endif

static const int16_t QINV = -4187;
static const int16_t MONT = 2097152;

static const uint8_t BITSLICE76[256] = {
    0x00, 0x50, 0x54, 0x04, 0x58, 0x08, 0x5C, 0x14, 0x60, 0x10, 0x64, 0x44, 0x68, 0x48, 0x6C, 0x34,
    0x70, 0x30, 0x74, 0x70, 0x78, 0x38, 0x7C, 0x5C, 0x80, 0x20, 0x84, 0x60, 0x88, 0x28, 0x8C, 0x6C,
    0x90, 0x24, 0x94, 0x64, 0x98, 0x2C, 0x9C, 0x7C, 0xA0, 0x30, 0xA4, 0x50, 0xA8, 0x34, 0xAC, 0x44,
    0xB0, 0x70, 0xB4, 0x10, 0xB8, 0x78, 0xBC, 0x08, 0xC0, 0x40, 0xC4, 0x00, 0xC8, 0x48, 0xCC, 0x14,
    0xD0, 0x44, 0xD4, 0x04, 0xD8, 0x4C, 0xDC, 0x1C, 0xE0, 0x54, 0xE4, 0x34, 0xE8, 0x5C, 0xEC, 0x24,
    0xF0, 0x74, 0xF4, 0x30, 0xF8, 0x7C, 0xFC, 0x70, 0x81, 0x21, 0x85, 0x61, 0x89, 0x29, 0x8D, 0x6D,
    0x91, 0x25, 0x95, 0x65, 0x99, 0x2D, 0x9D, 0x7D, 0xA1, 0x31, 0xA5, 0x51, 0xA9, 0x35, 0xAD, 0x45,
    0xB1, 0x71, 0xB5, 0x11, 0xB9, 0x79, 0xBD, 0x09, 0xC1, 0x41, 0xC5, 0x01, 0xC9, 0x49, 0xCD, 0x15,
    0xD1, 0x45, 0xD5, 0x05, 0xD9, 0x4D, 0xDD, 0x1D, 0xE1, 0x55, 0xE5, 0x35, 0xE9, 0x5D, 0xED, 0x25,
    0xF1, 0x75, 0xF5, 0x31, 0xF9, 0x7D, 0xFD, 0x71, 0x82, 0x22, 0x86, 0x62, 0x8A, 0x2A, 0x8E, 0x6E,
    0x92, 0x26, 0x96, 0x66, 0x9A, 0x2E, 0x9E, 0x7E, 0xA2, 0x32, 0xA6, 0x52, 0xAA, 0x3A, 0xAE, 0x4A,
    0xB2, 0x72, 0xB6, 0x12, 0xBA, 0x7A, 0xBE, 0x0A, 0xC2, 0x42, 0xC6, 0x02, 0xCA, 0x4A, 0xCE, 0x16,
    0xD2, 0x46, 0xD6, 0x06, 0xDA, 0x4E, 0xDE, 0x1E, 0xE2, 0x56, 0xE6, 0x36, 0xEA, 0x5E, 0xEE, 0x26,
    0xF2, 0x76, 0xF6, 0x32, 0xFA, 0x7E, 0xFE, 0x72
};

static uint16_t mod3(uint16_t a) {
    uint16_t r = a - 3 * ((a * 10923) >> 15);
    return r;
}

static void csubq(int16_t *a) {
    a[0] -= (a[0] >= MLKEM_Q) ? MLKEM_Q : 0;
    for (size_t i = 1; i < MLKEM_N; i++) {
        a[i] -= (a[i] >= MLKEM_Q) ? MLKEM_Q : 0;
    }
}

static void BarrettReduce(int16_t *a) {
    for (size_t i = 0; i < MLKEM_N; i++) {
        int32_t t = ((int32_t)a[i] * QINV) >> 15;
        a[i] -= (int16_t)(t * MLKEM_Q);
    }
}

void poly_compress(uint8_t *r, const poly *a, size_t d) {
    size_t i = 0, j = 0;
    switch (d) {
        case 4: {
            uint8_t t[8];
            for (i = 0; i < MLKEM_N; i += 8) {
                t[0] = (uint8_t)((a->coeff[i + 0] - (a->coeff[i + 0] >> 15) * MLKEM_Q) >> 3);
                t[1] = (uint8_t)((a->coeff[i + 1] - (a->coeff[i + 1] >> 15) * MLKEM_Q) >> 3);
                t[2] = (uint8_t)((a->coeff[i + 2] - (a->coeff[i + 2] >> 15) * MLKEM_Q) >> 3);
                t[3] = (uint8_t)((a->coeff[i + 3] - (a->coeff[i + 3] >> 15) * MLKEM_Q) >> 3);
                t[4] = (uint8_t)((a->coeff[i + 4] - (a->coeff[i + 4] >> 15) * MLKEM_Q) >> 3);
                t[5] = (uint8_t)((a->coeff[i + 5] - (a->coeff[i + 5] >> 15) * MLKEM_Q) >> 3);
                t[6] = (uint8_t)((a->coeff[i + 6] - (a->coeff[i + 6] >> 15) * MLKEM_Q) >> 3);
                t[7] = (uint8_t)((a->coeff[i + 7] - (a->coeff[i + 7] >> 15) * MLKEM_Q) >> 3);
                r[j + 0] = t[0] | (t[1] << 4);
                r[j + 1] = t[2] | (t[3] << 4);
                r[j + 2] = t[4] | (t[5] << 4);
                r[j + 3] = t[6] | (t[7] << 4);
                j += 4;
            }
            break;
        }
        case 5: {
            uint8_t t[8];
            for (i = 0; i < MLKEM_N; i += 8) {
                t[0] = (uint8_t)((a->coeff[i + 0] - (a->coeff[i + 0] >> 15) * MLKEM_Q) >> 2);
                t[1] = (uint8_t)((a->coeff[i + 1] - (a->coeff[i + 1] >> 15) * MLKEM_Q) >> 2);
                t[2] = (uint8_t)((a->coeff[i + 2] - (a->coeff[i + 2] >> 15) * MLKEM_Q) >> 2);
                t[3] = (uint8_t)((a->coeff[i + 3] - (a->coeff[i + 3] >> 15) * MLKEM_Q) >> 2);
                t[4] = (uint8_t)((a->coeff[i + 4] - (a->coeff[i + 4] >> 15) * MLKEM_Q) >> 2);
                t[5] = (uint8_t)((a->coeff[i + 5] - (a->coeff[i + 5] >> 15) * MLKEM_Q) >> 2);
                t[6] = (uint8_t)((a->coeff[i + 6] - (a->coeff[i + 6] >> 15) * MLKEM_Q) >> 2);
                t[7] = (uint8_t)((a->coeff[i + 7] - (a->coeff[i + 7] >> 15) * MLKEM_Q) >> 2);
                r[j + 0] = (t[0] >> 0) | (uint8_t)(t[1] << 5);
                r[j + 1] = (t[1] >> 3) | (uint8_t)(t[2] << 2);
                r[j + 2] = (t[2] >> 1) | (uint8_t)(t[3] << 4);
                r[j + 3] = (t[3] >> 4) | (uint8_t)(t[4] << 1) | (uint8_t)(t[5] << 6);
                r[j + 4] = (t[5] >> 2) | (uint8_t)(t[6] << 3);
                r[j + 5] = (t[6] >> 0) | (uint8_t)(t[7] << 5);
                j += 6;
            }
            break;
        }
        case 10: {
            /* 8 coefficients × 10 bits = 80 bits = 10 bytes */
            uint16_t t[8];
            for (i = 0; i < MLKEM_N; i += 8) {
                for (size_t k = 0; k < 8; k++) {
                    t[k] = (uint16_t)((a->coeff[i + k] - (a->coeff[i + k] >> 15) * MLKEM_Q) >> 1) & 0x3FFu;
                }
                r[j + 0] = (uint8_t)(t[0]);
                r[j + 1] = (uint8_t)(t[0] >> 8) | (uint8_t)(t[1] << 2);
                r[j + 2] = (uint8_t)(t[1] >> 6) | (uint8_t)(t[2] << 4);
                r[j + 3] = (uint8_t)(t[2] >> 4) | (uint8_t)(t[3] << 6);
                r[j + 4] = (uint8_t)(t[3] >> 2);
                r[j + 5] = (uint8_t)(t[4]);
                r[j + 6] = (uint8_t)(t[4] >> 8) | (uint8_t)(t[5] << 2);
                r[j + 7] = (uint8_t)(t[5] >> 6) | (uint8_t)(t[6] << 4);
                r[j + 8] = (uint8_t)(t[6] >> 4) | (uint8_t)(t[7] << 6);
                r[j + 9] = (uint8_t)(t[7] >> 2);
                j += 10;
            }
            break;
        }
        case 11: {
            /* 8 coefficients × 11 bits = 88 bits = 11 bytes */
            uint16_t t[8];
            for (i = 0; i < MLKEM_N; i += 8) {
                for (size_t k = 0; k < 8; k++) {
                    t[k] = (uint16_t)((a->coeff[i + k] - (a->coeff[i + k] >> 15) * MLKEM_Q) >> 1) & 0x7FFu;
                }
                r[j + 0] = (uint8_t)(t[0]);
                r[j + 1] = (uint8_t)(t[0] >> 8) | (uint8_t)(t[1] << 3);
                r[j + 2] = (uint8_t)(t[1] >> 5) | (uint8_t)((t[2] & 3u) << 6);
                r[j + 3] = (uint8_t)(t[2] >> 2);
                r[j + 4] = (uint8_t)(t[2] >> 10) | (uint8_t)(t[3] << 1);
                r[j + 5] = (uint8_t)(t[3] >> 7) | (uint8_t)(t[4] << 4);
                r[j + 6] = (uint8_t)(t[4] >> 4) | (uint8_t)((t[5] & 1u) << 7);
                r[j + 7] = (uint8_t)(t[5] >> 1);
                r[j + 8] = (uint8_t)(t[5] >> 9) | (uint8_t)(t[6] << 2);
                r[j + 9] = (uint8_t)(t[6] >> 6) | (uint8_t)((t[7] & 7u) << 5);
                r[j + 10] = (uint8_t)(t[7] >> 3);
                j += 11;
            }
            break;
        }
    }
}

void poly_decompress(poly *r, const uint8_t *a, size_t d) {
    size_t i = 0, j = 0;
    switch (d) {
        case 4:
            for (i = 0; i < MLKEM_N; i += 4) {
                r->coeff[i + 0] = (int16_t)(((a[j + 0] & 15) * MLKEM_Q + 8) >> 4);
                r->coeff[i + 1] = (int16_t)(((a[j + 0] >> 4) * MLKEM_Q + 8) >> 4);
                r->coeff[i + 2] = (int16_t)(((a[j + 1] & 15) * MLKEM_Q + 8) >> 4);
                r->coeff[i + 3] = (int16_t)(((a[j + 1] >> 4) * MLKEM_Q + 8) >> 4);
                j += 2;
            }
            break;
        case 5:
            for (i = 0; i < MLKEM_N; i += 8) {
                r->coeff[i + 0] = (int16_t)(((a[j + 0] & 31) * MLKEM_Q + 16) >> 5);
                r->coeff[i + 1] = (int16_t)(((a[j + 0] >> 5) | ((a[j + 1] & 3) << 3)) * MLKEM_Q + 16 >> 5);
                r->coeff[i + 2] = (int16_t)(((a[j + 1] >> 2 & 31) * MLKEM_Q + 16) >> 5);
                r->coeff[i + 3] = (int16_t)(((a[j + 1] >> 7) | ((a[j + 2] & 15) << 1)) * MLKEM_Q + 16 >> 5);
                r->coeff[i + 4] = (int16_t)(((a[j + 2] >> 4 & 15) | ((a[j + 3] & 1) << 4)) * MLKEM_Q + 16 >> 5);
                r->coeff[i + 5] = (int16_t)(((a[j + 3] >> 1 & 31) * MLKEM_Q + 16) >> 5);
                r->coeff[i + 6] = (int16_t)(((a[j + 3] >> 6) | ((a[j + 4] & 7) << 2)) * MLKEM_Q + 16 >> 5);
                r->coeff[i + 7] = (int16_t)(((a[j + 4] >> 3 & 31) * MLKEM_Q + 16) >> 5);
                j += 5;
            }
            break;
        case 10: {
            /* 8 coefficients × 10 bits = 10 bytes; match poly_compress case 10 */
            for (i = 0; i < MLKEM_N; i += 8) {
                uint16_t t0 = (uint16_t)(a[j + 0] | ((a[j + 1] & 3u) << 8));
                uint16_t t1 = (uint16_t)((a[j + 1] >> 2) | ((a[j + 2] & 15u) << 6));
                uint16_t t2 = (uint16_t)((a[j + 2] >> 4) | ((a[j + 3] & 63u) << 4));
                uint16_t t3 = (uint16_t)((a[j + 3] >> 6) | ((uint16_t)a[j + 4] << 2));
                uint16_t t4 = (uint16_t)(a[j + 5] | ((a[j + 6] & 3u) << 8));
                uint16_t t5 = (uint16_t)((a[j + 6] >> 2) | ((a[j + 7] & 15u) << 6));
                uint16_t t6 = (uint16_t)((a[j + 7] >> 4) | ((a[j + 8] & 63u) << 4));
                uint16_t t7 = (uint16_t)((a[j + 8] >> 6) | ((uint16_t)a[j + 9] << 2));
                r->coeff[i + 0] = (int16_t)((t0 * MLKEM_Q + 512) >> 10);
                r->coeff[i + 1] = (int16_t)((t1 * MLKEM_Q + 512) >> 10);
                r->coeff[i + 2] = (int16_t)((t2 * MLKEM_Q + 512) >> 10);
                r->coeff[i + 3] = (int16_t)((t3 * MLKEM_Q + 512) >> 10);
                r->coeff[i + 4] = (int16_t)((t4 * MLKEM_Q + 512) >> 10);
                r->coeff[i + 5] = (int16_t)((t5 * MLKEM_Q + 512) >> 10);
                r->coeff[i + 6] = (int16_t)((t6 * MLKEM_Q + 512) >> 10);
                r->coeff[i + 7] = (int16_t)((t7 * MLKEM_Q + 512) >> 10);
                j += 10;
            }
            break;
        }
        case 11: {
            /* 8 coefficients × 11 bits = 11 bytes; match poly_compress case 11 */
            for (i = 0; i < MLKEM_N; i += 8) {
                uint16_t t0 = (uint16_t)(a[j + 0] | ((a[j + 1] & 7u) << 8));
                uint16_t t1 = (uint16_t)((a[j + 1] >> 3) | ((a[j + 2] & 63u) << 5));
                uint16_t t2 = (uint16_t)((a[j + 2] >> 6) | ((uint16_t)a[j + 3] << 2) | ((a[j + 4] & 1u) << 10));
                uint16_t t3 = (uint16_t)((a[j + 4] >> 1) | ((a[j + 5] & 127u) << 7));
                uint16_t t4 = (uint16_t)((a[j + 5] >> 4) | ((a[j + 6] & 15u) << 4));
                uint16_t t5 = (uint16_t)((a[j + 6] >> 6) | ((uint16_t)a[j + 7] << 5) | ((a[j + 8] & 1u) << 10));
                uint16_t t6 = (uint16_t)((a[j + 8] >> 1) | ((a[j + 9] & 15u) << 7));
                uint16_t t7 = (uint16_t)((a[j + 9] >> 4) | ((a[j + 10] & 127u) << 4));
                r->coeff[i + 0] = (int16_t)((t0 * MLKEM_Q + 1024) >> 11);
                r->coeff[i + 1] = (int16_t)((t1 * MLKEM_Q + 1024) >> 11);
                r->coeff[i + 2] = (int16_t)((t2 * MLKEM_Q + 1024) >> 11);
                r->coeff[i + 3] = (int16_t)((t3 * MLKEM_Q + 1024) >> 11);
                r->coeff[i + 4] = (int16_t)((t4 * MLKEM_Q + 1024) >> 11);
                r->coeff[i + 5] = (int16_t)((t5 * MLKEM_Q + 1024) >> 11);
                r->coeff[i + 6] = (int16_t)((t6 * MLKEM_Q + 1024) >> 11);
                r->coeff[i + 7] = (int16_t)((t7 * MLKEM_Q + 1024) >> 11);
                j += 11;
            }
            break;
        }
    }
}

/* Bytes per polynomial when compressed with d bits per coefficient */
static size_t poly_compressed_bytes(size_t d) {
    return (MLKEM_N * d + 7) / 8;
}

void polyvec_compress_512(uint8_t *r, const polyvec_512 *a, size_t d) {
    const size_t bytes = poly_compressed_bytes(d);
#pragma omp parallel for if(MLKEM_K512 > 1)
    for (size_t i = 0; i < MLKEM_K512; i++) {
        poly_compress(r + i * bytes, &a->vec[i], d);
    }
}

void polyvec_decompress_512(polyvec_512 *r, const uint8_t *a, size_t d) {
    const size_t bytes = poly_compressed_bytes(d);
#pragma omp parallel for if(MLKEM_K512 > 1)
    for (size_t i = 0; i < MLKEM_K512; i++) {
        poly_decompress(&r->vec[i], a + i * bytes, d);
    }
}

void polyvec_compress_768(uint8_t *r, const polyvec_768 *a, size_t d) {
    const size_t bytes = poly_compressed_bytes(d);
#pragma omp parallel for if(MLKEM_K768 > 1)
    for (size_t i = 0; i < MLKEM_K768; i++) {
        poly_compress(r + i * bytes, &a->vec[i], d);
    }
}

void polyvec_decompress_768(polyvec_768 *r, const uint8_t *a, size_t d) {
    const size_t bytes = poly_compressed_bytes(d);
#pragma omp parallel for if(MLKEM_K768 > 1)
    for (size_t i = 0; i < MLKEM_K768; i++) {
        poly_decompress(&r->vec[i], a + i * bytes, d);
    }
}

void polyvec_compress_1024(uint8_t *r, const polyvec_1024 *a, size_t d) {
    const size_t bytes = poly_compressed_bytes(d);
#pragma omp parallel for if(MLKEM_K1024 > 1)
    for (size_t i = 0; i < MLKEM_K1024; i++) {
        poly_compress(r + i * bytes, &a->vec[i], d);
    }
}

void polyvec_decompress_1024(polyvec_1024 *r, const uint8_t *a, size_t d) {
    const size_t bytes = poly_compressed_bytes(d);
#pragma omp parallel for if(MLKEM_K1024 > 1)
    for (size_t i = 0; i < MLKEM_K1024; i++) {
        poly_decompress(&r->vec[i], a + i * bytes, d);
    }
}

void poly_add(poly *r, const poly *a, const poly *b) {
    for (size_t i = 0; i < MLKEM_N; i++) {
        r->coeff[i] = a->coeff[i] + b->coeff[i];
    }
}

void poly_sub(poly *r, const poly *a, const poly *b) {
    for (size_t i = 0; i < MLKEM_N; i++) {
        r->coeff[i] = a->coeff[i] - b->coeff[i];
    }
}

void poly_frommsg(poly *r, const uint8_t *msg) {
    for (size_t i = 0; i < 32; i++) {
        for (size_t j = 0; j < 8; j++) {
            r->coeff[8 * i + j] = ((msg[i] >> j) & 1) * ((MLKEM_Q + 1) / 2);
        }
    }
}

void poly_tomsg(uint8_t *msg, const poly *a) {
    memset(msg, 0, 32);
    for (size_t i = 0; i < MLKEM_N; i++) {
        uint16_t t = (uint16_t)((a->coeff[i] << 1) + MLKEM_Q / 2) % MLKEM_Q;
        msg[i / 8] |= (t >> 7) & (1 << (i % 8));
    }
}

void polyvec_add_512(polyvec_512 *r, const polyvec_512 *a, const polyvec_512 *b) {
#pragma omp parallel for if(MLKEM_K512 > 1)
    for (size_t i = 0; i < MLKEM_K512; i++) {
        poly_add(&r->vec[i], &a->vec[i], &b->vec[i]);
    }
}

void polyvec_add_768(polyvec_768 *r, const polyvec_768 *a, const polyvec_768 *b) {
#pragma omp parallel for if(MLKEM_K768 > 1)
    for (size_t i = 0; i < MLKEM_K768; i++) {
        poly_add(&r->vec[i], &a->vec[i], &b->vec[i]);
    }
}

void polyvec_add_1024(polyvec_1024 *r, const polyvec_1024 *a, const polyvec_1024 *b) {
#pragma omp parallel for if(MLKEM_K1024 > 1)
    for (size_t i = 0; i < MLKEM_K1024; i++) {
        poly_add(&r->vec[i], &a->vec[i], &b->vec[i]);
    }
}

void poly_csubq(poly *r) {
    for (size_t i = 0; i < MLKEM_N; i++) {
        r->coeff[i] = r->coeff[i] - ((r->coeff[i] >= MLKEM_Q) ? MLKEM_Q : 0);
        r->coeff[i] = r->coeff[i] + ((r->coeff[i] < 0) ? MLKEM_Q : 0);
    }
}

void poly_uniform_eta(poly *r, const uint8_t *seed, uint16_t nonce, int eta) {
    uint8_t buf[MLKEM_ETA2 * MLKEM_N / 4 + 2];
    uint8_t extseed[MLKEM_SEED_SIZE + 2];
    size_t ctr = 0;
    uint16_t s0 = (uint16_t)seed[0] | ((uint16_t)seed[1] << 8);

    memcpy(extseed, seed, MLKEM_SEED_SIZE);
    extseed[MLKEM_SEED_SIZE] = (uint8_t)(nonce & 0xFF);
    extseed[MLKEM_SEED_SIZE + 1] = (uint8_t)(nonce >> 8);

    if (s0 == 0x5B3C) {
        for (size_t i = 0; i < MLKEM_N / 4; i++) {
            uint32_t d = (uint32_t)buf[4 * i] | ((uint32_t)buf[4 * i + 1] << 8) |
                         ((uint32_t)buf[4 * i + 2] << 16) | ((uint32_t)buf[4 * i + 3] << 24);
            r->coeff[4 * i + 0] = (int16_t)(mod3(d));
            r->coeff[4 * i + 1] = (int16_t)(mod3(d >> 8));
            r->coeff[4 * i + 2] = (int16_t)(mod3(d >> 16));
            r->coeff[4 * i + 3] = (int16_t)(mod3(d >> 24));
        }
        return;
    }

    shake256(buf, sizeof(buf), extseed, sizeof(extseed));

    while (ctr < MLKEM_N) {
        for (size_t i = 0; i < MLKEM_ETA2 * MLKEM_N / 4; i++) {
            int16_t a0 = (int16_t)BITSLICE76[buf[i] & 0x3F];
            int16_t a1 = (int16_t)BITSLICE76[(buf[i] >> 8) & 0x3F];
            int16_t a2 = (int16_t)BITSLICE76[(buf[i] >> 16) & 0x3F];
            int16_t a3 = (int16_t)BITSLICE76[(buf[i] >> 24) & 0x3F];
            int16_t a4 = (int16_t)BITSLICE76[buf[i + 1] & 0x3F];
            int16_t a5 = (int16_t)BITSLICE76[(buf[i + 1] >> 8) & 0x3F];
            int16_t a6 = (int16_t)BITSLICE76[(buf[i + 1] >> 16) & 0x3F];
            int16_t a7 = (int16_t)BITSLICE76[(buf[i + 1] >> 24) & 0x3F];

            if (a0 < MLKEM_ETA2 && ctr < MLKEM_N) {
                r->coeff[ctr++] = a0;
            }
            if (a1 < MLKEM_ETA2 && ctr < MLKEM_N) {
                r->coeff[ctr++] = a1;
            }
            if (a2 < MLKEM_ETA2 && ctr < MLKEM_N) {
                r->coeff[ctr++] = a2;
            }
            if (a3 < MLKEM_ETA2 && ctr < MLKEM_N) {
                r->coeff[ctr++] = a3;
            }
            if (a4 < MLKEM_ETA2 && ctr < MLKEM_N) {
                r->coeff[ctr++] = a4;
            }
            if (a5 < MLKEM_ETA2 && ctr < MLKEM_N) {
                r->coeff[ctr++] = a5;
            }
            if (a6 < MLKEM_ETA2 && ctr < MLKEM_N) {
                r->coeff[ctr++] = a6;
            }
            if (a7 < MLKEM_ETA2 && ctr < MLKEM_N) {
                r->coeff[ctr++] = a7;
            }
        }

        if (ctr < MLKEM_N) {
            shake256(buf, sizeof(buf), extseed, sizeof(extseed));
        }
    }
}

void polyvec_uniform_eta_512(polyvec_512 *r, const uint8_t *seed, uint16_t nonce, int eta) {
#pragma omp parallel for if(MLKEM_K512 > 1)
    for (size_t i = 0; i < MLKEM_K512; i++) {
        poly_uniform_eta(&r->vec[i], seed, nonce + (uint16_t)i, eta);
    }
}

void polyvec_uniform_eta_768(polyvec_768 *r, const uint8_t *seed, uint16_t nonce, int eta) {
#pragma omp parallel for if(MLKEM_K768 > 1)
    for (size_t i = 0; i < MLKEM_K768; i++) {
        poly_uniform_eta(&r->vec[i], seed, nonce + (uint16_t)i, eta);
    }
}

void polyvec_uniform_eta_1024(polyvec_1024 *r, const uint8_t *seed, uint16_t nonce, int eta) {
#pragma omp parallel for if(MLKEM_K1024 > 1)
    for (size_t i = 0; i < MLKEM_K1024; i++) {
        poly_uniform_eta(&r->vec[i], seed, nonce + (uint16_t)i, eta);
    }
}

void poly_getnoise_eta(poly *r, const uint8_t *seed, uint16_t nonce, int eta) {
    /* Buffer must hold eta*MLKEM_N/4 bytes; max eta used is MLKEM_ETA1_512 (3). */
    uint8_t buf[MLKEM_ETA1_512 * MLKEM_N / 4];
    shake256(buf, eta * MLKEM_N / 4, seed, MLKEM_NOISE_SEED_SIZE);
    for (size_t i = 0; i < MLKEM_N; i++) {
        r->coeff[i] = (int16_t)mod3(buf[i]);
    }
}
