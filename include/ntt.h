#ifndef MLKEM_NTT_H
#define MLKEM_NTT_H

#include <stdint.h>
#include "params.h"
#include "poly.h"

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

#endif
