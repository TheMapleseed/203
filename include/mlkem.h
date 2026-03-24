/*
 * ML-KEM-768 (FIPS 203) — deterministic API wired to PQClean in src/mlkem.c
 */
#ifndef MLKEM_H
#define MLKEM_H

#include <stdint.h>
#include "params.h"

#define MLKEM768_EK_SIZE MLKEM_768_EK_SIZE
#define MLKEM768_DK_SIZE MLKEM_768_DK_SIZE
#define MLKEM768_CT_SIZE MLKEM_768_CT_SIZE
#define MLKEM768_SS_SIZE MLKEM_768_SS_SIZE

void mlkem768_keygen(uint8_t *ek, uint8_t *dk, const uint8_t *seed);
void mlkem768_encaps(uint8_t *c, uint8_t *ss, const uint8_t *ek, const uint8_t *m);
void mlkem768_decaps(uint8_t *ss, const uint8_t *c, const uint8_t *dk);

int mlkem768_keygen_random(uint8_t *ek, uint8_t *dk);
int mlkem768_encaps_random(uint8_t *c, uint8_t *ss, const uint8_t *ek);

#endif
