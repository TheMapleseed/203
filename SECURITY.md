# Security review (ML-KEM implementation)

This document summarizes a security review of the codebase. **Address critical and high findings before use in production.**

---

## Critical

### 1. Keygen is deterministic (no cryptographic randomness)

**Location:** `src/mlkem.c` — `mlkem768_keygen`, `mlkem512_keygen`, `mlkem1024_keygen`

**Issue:** Key generation uses fixed all-zero seeds:

```c
uint8_t seed[MLKEM_SEED_SIZE] = {0};
uint8_t noise_seed[MLKEM_NOISE_SEED_SIZE] = {0};
// ...
sha3_256(ek_seed, ek_seed, 0);  // hashes zero bytes
```

Every call produces the **same keypair**. An attacker can compute any user’s secret key.

**Recommendation:** Keygen must be driven by cryptographically secure randomness. Options:

- Add an API that takes a 32-byte random seed from the caller, e.g. `mlkem768_keygen_from_seed(ek, dk, seed)`, and use that (and a derived noise seed) instead of zeros.
- Or document that the current keygen is **test-only** and that the application must replace it or inject randomness (e.g. by linking a different `mlkem*_keygen` that uses the OS RNG).

**Status:** **Fixed.** Keygen now takes a 32-byte `seed` from the caller: `mlkem*_keygen(ek, dk, seed)`. The caller must supply `MLKEM_SEED_SIZE` (32) bytes of cryptographically random data (e.g. from the OS RNG). Internal `ek_seed` and `noise_seed` are derived from `seed` via SHA3-256.

---

### 2. Buffer overflow in `poly_getnoise_eta`

**Location:** `src/poly.c` — `poly_getnoise_eta`

**Issue:** The buffer is declared as `uint8_t buf[MLKEM_ETA1_512]` (3 bytes) but `shake256` is called with output length `eta * MLKEM_N / 4` (e.g. 128 bytes for eta=2). This writes far past the end of `buf` and corrupts the stack.

**Impact:** Undefined behavior, possible crash or code execution.

**Fix:** Use a buffer at least `(eta * MLKEM_N / 4)` bytes. The maximum `eta` used with this function is `MLKEM_ETA2` (2); for safety use a size that also covers `MLKEM_ETA1_512` (3), e.g. `3 * MLKEM_N / 4`.

**Status:** Fixed in tree: buffer size set to `MLKEM_ETA1_512 * MLKEM_N / 4`.

---

## High

### 3. Out-of-bounds read in `poly_compress` (d=10 and d=11)

**Location:** `src/poly.c` — `poly_compress`, `case 10` and `case 11`

**Issue:** Only `t[0]..t[7]` are written (8 elements), but the packing expressions use `t[8]` through `t[14]`. The array is declared as `uint8_t t[8]`, so this reads past the end of the array.

**Impact:** Undefined behavior; wrong ciphertext/key encoding and possible leaks or crashes.

**Recommendation:** Fix the encoding to use only 8 coefficients per block with correct 10- or 11-bit packing (e.g. use `uint16_t t[8]` for 10/11-bit values and pack into 10 or 11 bytes), or adopt the encoding from a reference implementation (e.g. FIPS 203 or pq-crystals).

**Status:** Fixed in tree: `poly_compress` / `poly_decompress` for d=10 and d=11 now use `uint16_t t[8]` and correct bit packing; decode updated to match.

---

### 4. Sensitive data clearing may be optimized away

**Location:** `src/mlkem.c` — all `memset(&sk, 0, ...)` (and similar) before return.

**Issue:** Compilers may remove “dead” `memset` calls that appear to only zero memory before the function exits. C11 `memset_s` (if available) or platform-specific APIs (e.g. `explicit_bzero`) are intended to avoid that.

**Recommendation:** Where available, use a secure clear (e.g. `explicit_bzero`, `SecureZeroMemory`, or `memset_s`) for buffers that hold secret keys, shared secrets, or encapsulation randomness. Document in README that callers should do the same for their own sensitive buffers.

**Status:** **Fixed.** A `secure_zero()` helper is used for all clearing of sensitive data. It uses volatile byte writes so the compiler cannot optimize the clear away. Callers should still use a secure wipe for their own buffers (see README Memory management).

---

## Medium

### 5. Constant-time considerations

**Location:** `src/ntt.c` (butterfly, NTT/invNTT), `src/poly.c` (`poly_csubq`, reduce-mod-Q), `src/mlkem.c` (reduce-mod-Q in loops).

**Issue:** Reduction uses branches on coefficient values, e.g. `if (x >= MLKEM_Q) x -= MLKEM_Q`. Those values depend on secrets. On some platforms this can leak via timing or branch-prediction side channels.

**Recommendation:** For higher assurance, consider constant-time reduction (e.g. masking and conditional subtract) and constant-time NTT/poly paths, especially in decapsulation. This is a hardening step; the main risks are already covered by fixing the critical/high items above.

**Status:** Documented; optional hardening.

---

### 6. No input validation

**Location:** All public API entry points.

**Issue:** The API did not check for NULL pointers; overlapping or undersized buffers can cause undefined behavior.

**Status:** **Mitigated.** All public functions (keygen, encaps, decaps) now check required pointers for NULL and return immediately without writing if any are NULL. Buffer size and overlap remain the caller's responsibility (see README Memory management).

---

### 7. Encapsulation randomness

**Location:** `mlkem*_encaps(..., const uint8_t *m)`.

**Issue:** The 32-byte message `m` is the encapsulation randomness. If the caller passes predictable or repeated values, the shared secret and ciphertext may be predictable or repeat.

**Recommendation:** Document that `m` must be 32 bytes of cryptographically secure random bytes per encapsulation (e.g. from the OS RNG).

**Status:** Documented here; can be added to README/API docs.

---

## Low / Informational

- **OpenMP and constant-time:** Parallel regions can change instruction timing. For maximum side-channel hardening, consider a build without OpenMP in sensitive environments, or ensure no secret-dependent scheduling.
- **Thread safety:** No static mutable state; concurrent calls with distinct buffers are safe. Shared buffers remain the caller’s responsibility.
- **FIPS 203 alignment:** Algorithm and parameter sets match FIPS 203; encoding/decoding (especially d=10/11) should be verified against the standard or a reference implementation once the poly_compress bug is fixed.

---

## Summary

| Severity  | Count | Status |
|-----------|-------|--------|
| Critical | 2     | Keygen: **fixed** (seed parameter). getnoise_eta: **fixed**. |
| High     | 2     | poly_compress d=10/11: **fixed**. Clearing: **fixed** (secure_zero). |
| Medium   | 3     | Validation: **mitigated** (NULL checks). Constant-time, encaps `m`: documented. |
| Low      | 2     | OpenMP/timing, FIPS alignment: documented. |

Critical and high issues are resolved. Keygen requires a 32-byte random seed from the caller; encaps requires 32 random bytes in `m`. Use your OS RNG.
