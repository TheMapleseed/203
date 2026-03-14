#ifndef MLKEM_H
#define MLKEM_H

#include <stdint.h>
#include <stddef.h>
#include "params.h"

#define MLKEM512_EK_SIZE MLKEM_512_EK_SIZE
#define MLKEM512_DK_SIZE MLKEM_512_DK_SIZE
#define MLKEM512_CT_SIZE MLKEM_512_CT_SIZE
#define MLKEM512_SS_SIZE MLKEM_512_SS_SIZE

#define MLKEM768_EK_SIZE MLKEM_768_EK_SIZE
#define MLKEM768_DK_SIZE MLKEM_768_DK_SIZE
#define MLKEM768_CT_SIZE MLKEM_768_CT_SIZE
#define MLKEM768_SS_SIZE MLKEM_768_SS_SIZE

#define MLKEM1024_EK_SIZE MLKEM_1024_EK_SIZE
#define MLKEM1024_DK_SIZE MLKEM_1024_DK_SIZE
#define MLKEM1024_CT_SIZE MLKEM_1024_CT_SIZE
#define MLKEM1024_SS_SIZE MLKEM_1024_SS_SIZE

/* Keygen: seed must be MLKEM_SEED_SIZE (32) bytes of cryptographically random data. */
void mlkem512_keygen(uint8_t *ek, uint8_t *dk, const uint8_t *seed);
void mlkem768_keygen(uint8_t *ek, uint8_t *dk, const uint8_t *seed);
void mlkem1024_keygen(uint8_t *ek, uint8_t *dk, const uint8_t *seed);

void mlkem512_encaps(uint8_t *c, uint8_t *ss, const uint8_t *ek, const uint8_t *m);
void mlkem768_encaps(uint8_t *c, uint8_t *ss, const uint8_t *ek, const uint8_t *m);
void mlkem1024_encaps(uint8_t *c, uint8_t *ss, const uint8_t *ek, const uint8_t *m);

void mlkem512_decaps(uint8_t *ss, const uint8_t *c, const uint8_t *dk);
void mlkem768_decaps(uint8_t *ss, const uint8_t *c, const uint8_t *dk);
void mlkem1024_decaps(uint8_t *ss, const uint8_t *c, const uint8_t *dk);

#endif
