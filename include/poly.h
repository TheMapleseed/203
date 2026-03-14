#ifndef MLKEM_POLY_H
#define MLKEM_POLY_H

#include <stddef.h>
#include <stdint.h>
#include "params.h"

typedef struct {
    int16_t coeff[MLKEM_N];
} poly;

typedef struct {
    poly vec[4];
} polyvec_512;

typedef struct {
    poly vec[3];
} polyvec_768;

typedef struct {
    poly vec[4];
} polyvec_1024;

void poly_compress(uint8_t *r, const poly *a, size_t d);
void poly_decompress(poly *r, const uint8_t *a, size_t d);

/* d = 12 for key encoding, d = MLKEM_DU* for ciphertext encoding */
void polyvec_compress_512(uint8_t *r, const polyvec_512 *a, size_t d);
void polyvec_decompress_512(polyvec_512 *r, const uint8_t *a, size_t d);
void polyvec_compress_768(uint8_t *r, const polyvec_768 *a, size_t d);
void polyvec_decompress_768(polyvec_768 *r, const uint8_t *a, size_t d);
void polyvec_compress_1024(uint8_t *r, const polyvec_1024 *a, size_t d);
void polyvec_decompress_1024(polyvec_1024 *r, const uint8_t *a, size_t d);

#define MLKEM_POLYVEC_D_KEY 12u

void poly_add(poly *r, const poly *a, const poly *b);
void poly_sub(poly *r, const poly *a, const poly *b);
void poly_frommsg(poly *r, const uint8_t *msg);
void poly_tomsg(uint8_t *msg, const poly *a);

void polyvec_add_512(polyvec_512 *r, const polyvec_512 *a, const polyvec_512 *b);
void polyvec_add_768(polyvec_768 *r, const polyvec_768 *a, const polyvec_768 *b);
void polyvec_add_1024(polyvec_1024 *r, const polyvec_1024 *a, const polyvec_1024 *b);

void poly_uniform_eta(poly *r, const uint8_t *seed, uint16_t nonce, int eta);
void polyvec_uniform_eta_512(polyvec_512 *r, const uint8_t *seed, uint16_t nonce, int eta);
void polyvec_uniform_eta_768(polyvec_768 *r, const uint8_t *seed, uint16_t nonce, int eta);
void polyvec_uniform_eta_1024(polyvec_1024 *r, const uint8_t *seed, uint16_t nonce, int eta);

void poly_getnoise_eta(poly *r, const uint8_t *seed, uint16_t nonce, int eta);

void poly_ntt(poly *r);
void poly_invntt(poly *r);
void polyvec_ntt_512(polyvec_512 *r);
void polyvec_ntt_768(polyvec_768 *r);
void polyvec_ntt_1024(polyvec_1024 *r);
void polyvec_invntt_512(polyvec_512 *r);
void polyvec_invntt_768(polyvec_768 *r);
void polyvec_invntt_1024(polyvec_1024 *r);

void polyvec_pointwise_acc_mont(poly *r, const polyvec_512 *a, const polyvec_512 *b);
void polyvec_pointwise_acc_mont_768(poly *r, const polyvec_768 *a, const polyvec_768 *b);
void polyvec_pointwise_acc_mont_1024(poly *r, const polyvec_1024 *a, const polyvec_1024 *b);

void poly_pointwise_mont(poly *r, const poly *a, const poly *b);

void poly_csubq(poly *r);

#endif
