#include "../include/ntt.h"
#include "../include/params.h"
#include <string.h>

#if defined(_OPENMP)
#include <omp.h>
#endif

static const int16_t ZETAS[128] = {
    -1044, -758, -857, -1471, -1909, -1522, -142, -2104, -506, -2705, 1713, 2228, 577, -285, -2137, 2721,
    1618, 1468, 1448, -3194, 2476, -1459, -1074, -2838, 1252, -2711, 2613, 1063, 1707, -1805, -337, -2892,
    101, 2476, 1179, 2779, -2286, -1476, -2281, 3047, -2826, -1831, 2411, 135, -2903, 331, 2352, 2693,
    -235, -3047, -3065, 351, 1831, 3548, 157, -1805, 1457, -2726, -1285, 1836, 1757, -2133, 3053, 1847,
    -1179, 3483, -3005, -1805, 2297, -2814, -1479, -1499, -2744, -697, -1592, 2476, 344, 2223, -2043,
    -2819, -1472, -2257, 3134, 2946, 2711, 1741, -2742, 2844, -1574, -2685, -2179, 1705, 1511, -1794,
    -2673, -2817, -2476, -1359, -2279, 2838, -1028, -2489, -2263, 2843, 2525, 494, 1491, 3043, -1860,
    -1571, -1059, 2833, 2476, 2711, 3120, 1592, 2869, 1063, 1479, -1015, 1899, 2476, 3088, 2735, 2693
};

static const uint16_t MONT = 1696;

static void butterfly(int16_t *a, int16_t *b, int16_t zeta) {
    int16_t t = (int16_t)(((int32_t)*b * zeta + 1024) >> 11);
    *b = *a - t;
    if (*b < 0) *b += MLKEM_Q;
    *a = *a + t;
    if (*a >= MLKEM_Q) *a -= MLKEM_Q;
}

void poly_ntt(poly *r) {
    uint8_t k = 1;
    uint8_t len = 128;

    while (len > 32) {
        for (size_t start = 0; start < MLKEM_N; start += 2 * len) {
            for (size_t j = start; j < start + len; j += 16) {
                size_t j_end = j + len / 2;
                for (size_t i = j; i < j + 8 && i < j_end; i++) {
                    int16_t t = r->coeff[i + len / 2];
                    r->coeff[i + len / 2] = r->coeff[i] - t;
                    if (r->coeff[i + len / 2] < 0) r->coeff[i + len / 2] += MLKEM_Q;
                    r->coeff[i] = r->coeff[i] + t;
                    if (r->coeff[i] >= MLKEM_Q) r->coeff[i] -= MLKEM_Q;

                    butterfly(&r->coeff[i + len / 2], &r->coeff[i], ZETAS[k++]);
                }
                for (size_t i = j + 8; i < j + 16 && i < j_end; i++) {
                    int16_t t = r->coeff[i + len / 2];
                    r->coeff[i + len / 2] = r->coeff[i] - t;
                    if (r->coeff[i + len / 2] < 0) r->coeff[i + len / 2] += MLKEM_Q;
                    r->coeff[i] = r->coeff[i] + t;
                    if (r->coeff[i] >= MLKEM_Q) r->coeff[i] -= MLKEM_Q;

                    butterfly(&r->coeff[i + len / 2], &r->coeff[i], ZETAS[k++]);
                }
            }
        }
        len >>= 1;
        k <<= 1;
    }

    for (size_t i = 0; i < MLKEM_N / 2; i++) {
        int16_t t = r->coeff[2 * i + 1];
        r->coeff[2 * i + 1] = r->coeff[2 * i] - t;
        if (r->coeff[2 * i + 1] < 0) r->coeff[2 * i + 1] += MLKEM_Q;
        r->coeff[2 * i] = r->coeff[2 * i] + t;
        if (r->coeff[2 * i] >= MLKEM_Q) r->coeff[2 * i] -= MLKEM_Q;

        butterfly(&r->coeff[2 * i + 1], &r->coeff[2 * i], ZETAS[k++]);
    }
}

void poly_invntt(poly *r) {
    uint8_t k = 127;
    uint8_t len = 32;

    for (size_t i = 0; i < MLKEM_N / 2; i++) {
        int16_t t = r->coeff[2 * i + 1];
        r->coeff[2 * i + 1] = r->coeff[2 * i] - t;
        if (r->coeff[2 * i + 1] < 0) r->coeff[2 * i + 1] += MLKEM_Q;
        r->coeff[2 * i] = r->coeff[2 * i] + t;
        if (r->coeff[2 * i] >= MLKEM_Q) r->coeff[2 * i] -= MLKEM_Q;

        butterfly(&r->coeff[2 * i + 1], &r->coeff[2 * i], ZETAS[k--]);
    }

    while (len < 128) {
        for (size_t start = 0; start < MLKEM_N; start += 2 * len) {
            for (size_t j = start; j < start + len; j += 16) {
                size_t j_end = j + len / 2;
                for (size_t i = j; i < j + 8 && i < j_end; i++) {
                    int16_t t = r->coeff[i + len / 2];
                    r->coeff[i + len / 2] = r->coeff[i] - t;
                    if (r->coeff[i + len / 2] < 0) r->coeff[i + len / 2] += MLKEM_Q;
                    r->coeff[i] = r->coeff[i] + t;
                    if (r->coeff[i] >= MLKEM_Q) r->coeff[i] -= MLKEM_Q;

                    butterfly(&r->coeff[i + len / 2], &r->coeff[i], ZETAS[k--]);
                }
                for (size_t i = j + 8; i < j + 16 && i < j_end; i++) {
                    int16_t t = r->coeff[i + len / 2];
                    r->coeff[i + len / 2] = r->coeff[i] - t;
                    if (r->coeff[i + len / 2] < 0) r->coeff[i + len / 2] += MLKEM_Q;
                    r->coeff[i] = r->coeff[i] + t;
                    if (r->coeff[i] >= MLKEM_Q) r->coeff[i] -= MLKEM_Q;

                    butterfly(&r->coeff[i + len / 2], &r->coeff[i], ZETAS[k--]);
                }
            }
        }
        len <<= 1;
        k <<= 1;
    }

    for (size_t i = 0; i < MLKEM_N; i++) {
        r->coeff[i] = (int16_t)(((int32_t)r->coeff[i] * MONT + 32768) >> 16);
    }
}

void polyvec_ntt_512(polyvec_512 *r) {
#pragma omp parallel for if(MLKEM_K512 > 1)
    for (size_t i = 0; i < MLKEM_K512; i++) {
        poly_ntt(&r->vec[i]);
    }
}

void polyvec_ntt_768(polyvec_768 *r) {
#pragma omp parallel for if(MLKEM_K768 > 1)
    for (size_t i = 0; i < MLKEM_K768; i++) {
        poly_ntt(&r->vec[i]);
    }
}

void polyvec_ntt_1024(polyvec_1024 *r) {
#pragma omp parallel for if(MLKEM_K1024 > 1)
    for (size_t i = 0; i < MLKEM_K1024; i++) {
        poly_ntt(&r->vec[i]);
    }
}

void polyvec_invntt_512(polyvec_512 *r) {
#pragma omp parallel for if(MLKEM_K512 > 1)
    for (size_t i = 0; i < MLKEM_K512; i++) {
        poly_invntt(&r->vec[i]);
    }
}

void polyvec_invntt_768(polyvec_768 *r) {
#pragma omp parallel for if(MLKEM_K768 > 1)
    for (size_t i = 0; i < MLKEM_K768; i++) {
        poly_invntt(&r->vec[i]);
    }
}

void polyvec_invntt_1024(polyvec_1024 *r) {
#pragma omp parallel for if(MLKEM_K1024 > 1)
    for (size_t i = 0; i < MLKEM_K1024; i++) {
        poly_invntt(&r->vec[i]);
    }
}

void poly_pointwise_mont(poly *r, const poly *a, const poly *b) {
    for (size_t i = 0; i < MLKEM_N; i++) {
        r->coeff[i] = (int16_t)(((int32_t)a->coeff[i] * b->coeff[i] + 1) * MONT >> 16);
    }
}

void polyvec_pointwise_acc_mont(poly *r, const polyvec_512 *a, const polyvec_512 *b) {
    poly t;
    memset(r->coeff, 0, sizeof(r->coeff));
    for (size_t i = 0; i < MLKEM_K512; i++) {
        poly_pointwise_mont(&t, &a->vec[i], &b->vec[i]);
        for (size_t j = 0; j < MLKEM_N; j++) {
            r->coeff[j] = r->coeff[j] + t.coeff[j];
            if (r->coeff[j] >= MLKEM_Q) r->coeff[j] -= MLKEM_Q;
        }
    }
}

void polyvec_pointwise_acc_mont_768(poly *r, const polyvec_768 *a, const polyvec_768 *b) {
    poly t;
    memset(r->coeff, 0, sizeof(r->coeff));
    for (size_t i = 0; i < MLKEM_K768; i++) {
        poly_pointwise_mont(&t, &a->vec[i], &b->vec[i]);
        for (size_t j = 0; j < MLKEM_N; j++) {
            r->coeff[j] = r->coeff[j] + t.coeff[j];
            if (r->coeff[j] >= MLKEM_Q) r->coeff[j] -= MLKEM_Q;
        }
    }
}

void polyvec_pointwise_acc_mont_1024(poly *r, const polyvec_1024 *a, const polyvec_1024 *b) {
    poly t;
    memset(r->coeff, 0, sizeof(r->coeff));
    for (size_t i = 0; i < MLKEM_K1024; i++) {
        poly_pointwise_mont(&t, &a->vec[i], &b->vec[i]);
        for (size_t j = 0; j < MLKEM_N; j++) {
            r->coeff[j] = r->coeff[j] + t.coeff[j];
            if (r->coeff[j] >= MLKEM_Q) r->coeff[j] -= MLKEM_Q;
        }
    }
}
