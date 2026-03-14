# ml-kem

A C23 compliant implementation of FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism (ML-KEM).

## Overview

This library provides a clean, C23-compliant implementation of ML-KEM supporting all three parameter sets:

- **ML-KEM-512**: Security level 1 (128-bit quantum security)
- **ML-KEM-768**: Security level 3 (192-bit quantum security)
- **ML-KEM-1024**: Security level 5 (256-bit quantum security)

## Features

- C23 compliant with `<stdbit.h>` and modern C features
- Clean, readable implementation following FIPS 203 specification
- Support for all three ML-KEM parameter sets
- **Multi-threaded (OpenMP)**: parallel NTT/invNTT, polyvec add/compress/decompress/uniform_eta, and coefficient loops for faster keygen, encaps, and decaps; scales with core count when built with `-fopenmp`
- Constant-time implementation considerations
- Portable C implementation

## Building

Single-threaded (no OpenMP):

```bash
cd src && gcc -std=c23 -O2 -Wall -Wextra -c mlkem.c fips202.c poly.c ntt.c
```

Multi-threaded (recommended for faster encrypt/decrypt; scales with core count):

```bash
cd src && gcc -std=c23 -O2 -Wall -Wextra -fopenmp -c mlkem.c fips202.c poly.c ntt.c
```

Link with `-fopenmp` when building an executable if you use the multi-threaded object files.

**Note:** On macOS, the system Clang does not support OpenMP. Either build without `-fopenmp` (threading disabled, code still works) or install GCC/OpenMP (e.g. `brew install libomp` and use `-Xpreprocessor -fopenmp -lomp` with clang, or use Homebrew’s `gcc`).

## Usage

```c
#include "mlkem.h"
#include <string.h>  /* for memcpy; use your OS RNG for seed and m */

int main(void) {
    // ML-KEM-768 example
    uint8_t seed[32];       /* 32 bytes from cryptographic RNG */
    uint8_t ek[MLKEM768_EK_SIZE];
    uint8_t dk[MLKEM768_DK_SIZE];
    uint8_t m[32];          /* 32 bytes from cryptographic RNG per encaps */
    uint8_t c[MLKEM768_CT_SIZE];
    uint8_t k[MLKEM768_SS_SIZE];

    // Get random seed (e.g. from getrandom(), /dev/urandom, or BCryptGenRandom)
    // randombytes(seed, 32);
    // For demo only: do not use zeros in production
    memset(seed, 0, 32);

    // Generate keypair from seed
    mlkem768_keygen(ek, dk, seed);

    // Get random m for encapsulation
    // randombytes(m, 32);
    memset(m, 0, 32);

    // Encapsulate
    mlkem768_encaps(c, k, ek, m);

    // Decapsulate
    uint8_t k2[MLKEM768_SS_SIZE];
    mlkem768_decaps(k2, c, dk);

    // k and k2 should be equal
}
```

## API

### Key Generation
`seed` must be `MLKEM_SEED_SIZE` (32) bytes of cryptographically random data.

```c
void mlkem512_keygen(uint8_t *ek, uint8_t *dk, const uint8_t *seed);
void mlkem768_keygen(uint8_t *ek, uint8_t *dk, const uint8_t *seed);
void mlkem1024_keygen(uint8_t *ek, uint8_t *dk, const uint8_t *seed);
```

### Encapsulation
```c
void mlkem512_encaps(uint8_t *c, uint8_t *ss, const uint8_t *ek, const uint8_t *m);
void mlkem768_encaps(uint8_t *c, uint8_t *ss, const uint8_t *ek, const uint8_t *m);
void mlkem1024_encaps(uint8_t *c, uint8_t *ss, const uint8_t *ek, const uint8_t *m);
```

### Decapsulation
```c
void mlkem512_decaps(uint8_t *ss, const uint8_t *c, const uint8_t *dk);
void mlkem768_decaps(uint8_t *ss, const uint8_t *c, const uint8_t *dk);
void mlkem1024_decaps(uint8_t *ss, const uint8_t *c, const uint8_t *dk);
```

## Sizes

| Parameter Set | Public Key (ek) | Secret Key (dk) | Ciphertext (c) | Shared Secret (ss) |
|---------------|-----------------|-----------------|----------------|--------------------|
| ML-KEM-512    | 800 bytes       | 1632 bytes      | 768 bytes      | 32 bytes           |
| ML-KEM-768    | 1184 bytes      | 2400 bytes      | 1088 bytes     | 32 bytes           |
| ML-KEM-1024   | 1568 bytes      | 3168 bytes      | 1568 bytes     | 32 bytes           |

## Memory management

- **Caller allocates**: All buffers (`ek`, `dk`, `c`, `ss`, `m`) are provided by the caller. Use the sizes in the table above or the `MLKEM*_EK_SIZE`, `MLKEM*_DK_SIZE`, etc. macros from `mlkem.h` so each buffer has at least the required length.
- **No heap**: The library does not use `malloc`/`free`. It only uses caller-provided pointers and stack-allocated temporaries. No internal static mutable state.
- **Sensitive data**: The implementation clears its own stack-allocated secrets (e.g. secret key vectors, noise polynomials) with `memset(..., 0, ...)` before returning. **You are responsible** for clearing any sensitive data you hold:
  - When you are done with `dk`, `ss`, or the encapsulation randomness `m`, overwrite them with zeros (or use a secure wipe such as `explicit_bzero` / `memset_s` where available) so the compiler is less likely to remove the clearing.
  - Public values `ek` and `c` need not be wiped for secrecy; wipe them if you care about hiding that a key or ciphertext was used.
- **Thread safety**: Safe to call from multiple threads with different buffers; no shared mutable globals. With OpenMP, each invocation uses internal parallelism over its own data.

## Security

See **[SECURITY.md](SECURITY.md)** for the security review. Keygen requires a 32-byte random **seed** from the caller; encaps requires 32 random bytes in **m**. Use your OS RNG (e.g. `getrandom`, `/dev/urandom`, `BCryptGenRandom`) to fill them. NULL pointers for required buffers are ignored (no-op).

## Specification

This implementation follows [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) (August 2024):
- Module-Lattice-Based Key-Encapsulation Mechanism Standard

## License

MIT License - See LICENSE file for details.
