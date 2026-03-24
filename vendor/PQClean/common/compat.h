/* Minimal PQClean compatibility (restored for ML-KEM-768 clean verify.c). */
#ifndef PQCLEAN_COMPAT_H
#define PQCLEAN_COMPAT_H

#include <stdint.h>

#if defined(__GNUC__) || defined(__clang__)
#define PQCLEAN_PREVENT_BRANCH_HACK(b) __asm__("" : "+r"(b) : : "memory")
#else
#define PQCLEAN_PREVENT_BRANCH_HACK(b) ((void)(b))
#endif

#endif
