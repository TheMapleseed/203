#include "../include/fips202.h"
#include "../include/params.h"
#include <string.h>

#define ROTL64(x, n) (((x) << (n)) | ((x) >> (64 - (n))))

static const uint64_t RHO[24] = {
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 66, 78, 91, 105, 120, 136, 153, 171, 190, 210, 231, 253, 276, 300
};

static const size_t ROUND_NBR[24] = {
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23
};

static const uint8_t PI[24] = {
    10, 7, 11, 17, 3, 5, 16, 2, 22, 14, 4, 6, 9, 15, 8, 21, 1, 20, 19, 18, 13, 12, 23, 24
};

static const uint8_t RC[24] = {
    1, 0x82, 0x8a, 0x00, 0x8b, 0x01, 0x81, 0x09, 0x8a, 0x83, 0x06, 0x03, 0x09,
    0x80, 0x02, 0x0a, 0x88, 0x82, 0x09, 0x80, 0x0b, 0x0c, 0x08, 0x88
};

static void keccakf(uint64_t *s) {
    uint64_t t, bc[5];

    for (size_t i = 0; i < 24; i++) {
        bc[0] = s[0] ^ s[5] ^ s[10] ^ s[15] ^ s[20];
        bc[1] = s[1] ^ s[6] ^ s[11] ^ s[16] ^ s[21];
        bc[2] = s[2] ^ s[7] ^ s[12] ^ s[17] ^ s[22];
        bc[3] = s[3] ^ s[8] ^ s[13] ^ s[18] ^ s[23];
        bc[4] = s[4] ^ s[9] ^ s[14] ^ s[19] ^ s[24];

        t = bc[4] ^ ROTL64(bc[1], 1);
        s[0] ^= t;
        s[5] ^= t;
        s[10] ^= t;
        s[15] ^= t;
        s[20] ^= t;

        t = bc[0] ^ ROTL64(bc[2], 1);
        s[1] ^= t;
        s[6] ^= t;
        s[11] ^= t;
        s[16] ^= t;
        s[21] ^= t;

        t = bc[1] ^ ROTL64(bc[3], 1);
        s[2] ^= t;
        s[7] ^= t;
        s[12] ^= t;
        s[17] ^= t;
        s[22] ^= t;

        t = bc[2] ^ ROTL64(bc[4], 1);
        s[3] ^= t;
        s[8] ^= t;
        s[13] ^= t;
        s[18] ^= t;
        s[23] ^= t;

        t = bc[3] ^ ROTL64(bc[0], 1);
        s[4] ^= t;
        s[9] ^= t;
        s[14] ^= t;
        s[19] ^= t;
        s[24] ^= t;

        for (size_t j = 0; j < 5; j++) {
            size_t idx = ROUND_NBR[i] * 5 + j;
            t = s[idx];
            s[idx] = ROTL64(t, RHO[idx % 25]);
        }

        for (size_t y = 0; y < 5; y++) {
            for (size_t x = 0; x < 5; x++) {
                size_t src = x + 5 * y;
                size_t dst = PI[x] - 1 + 5 * ((y + x - 1) % 5);
                if (dst >= 25) dst -= 25;
                bc[y * 5 + x] = s[dst];
            }
        }

        for (size_t y = 0; y < 5; y++) {
            for (size_t x = 0; x < 5; x++) {
                s[y * 5 + x] = bc[y * 5 + x] ^ ((~bc[(y + 2) * 5 + x]) & bc[(y + 1) * 5 + x]);
            }
        }

        s[ROUND_NBR[i] * 5] ^= RC[i];
    }
}

static void absorb(uint64_t *s, size_t r, const uint8_t *in, size_t inlen, uint8_t p) {
    size_t i;

    for (i = 0; i < inlen; i++) {
        s[i / 8] ^= ((uint64_t)in[i]) << (8 * (i % 8));
    }

    s[r / 8] ^= ((uint64_t)p) << (8 * (r % 8));
    s[(r + 7) / 8] ^= 0x80;
    keccakf(s);
}

static void squeeze(uint8_t *out, size_t outlen, uint64_t *s, size_t r) {
    size_t i = 0;
    while (i < outlen) {
        for (size_t j = 0; j < r / 8 && i < outlen; j++) {
            out[i++] = (uint8_t)(s[j] >> (8 * j));
        }
        if (i < outlen) {
            keccakf(s);
        }
    }
}

void shake128_absorb(uint64_t *s, const uint8_t *in, size_t inlen) {
    absorb(s, SHAKE128_RATE, in, inlen, 0x1f);
}

void shake128_squeeze(uint8_t *out, size_t outlen, uint64_t *s) {
    squeeze(out, outlen, s, SHAKE128_RATE);
}

void shake256_absorb(uint64_t *s, const uint8_t *in, size_t inlen) {
    absorb(s, SHAKE256_RATE, in, inlen, 0x1f);
}

void shake256_squeeze(uint8_t *out, size_t outlen, uint64_t *s) {
    squeeze(out, outlen, s, SHAKE256_RATE);
}

void sha3_256(uint8_t *h, const uint8_t *in, size_t inlen) {
    uint64_t s[25] = {0};
    absorb(s, SHA3_256_RATE, in, inlen, 0x06);
    squeeze(h, 32, s, SHA3_256_RATE);
}

void sha3_512(uint8_t *h, const uint8_t *in, size_t inlen) {
    uint64_t s[25] = {0};
    absorb(s, SHA3_512_RATE, in, inlen, 0x06);
    squeeze(h, 64, s, SHA3_512_RATE);
}

void shake128(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen) {
    uint64_t s[25] = {0};
    shake128_absorb(s, in, inlen);
    shake128_squeeze(out, outlen, s);
}

void shake256(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen) {
    uint64_t s[25] = {0};
    shake256_absorb(s, in, inlen);
    shake256_squeeze(out, outlen, s);
}
