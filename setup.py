"""Build fips203_tunnel_native C extension (same sources as Node binding, minus N-API)."""
from __future__ import annotations

import sys

from setuptools import Extension, setup

PQ768 = "vendor/PQClean/crypto_kem/ml-kem-768/clean"

# Paths must be relative to this file (setuptools requires this for sdists / editable wheels).
SOURCES = [
    "src/python_binding.c",
    "src/fips203_frame.c",
    "src/fips203_msgpack.c",
    "MSGPACK-C/src/msgpack.c",
    "MSGPACK-C/src/msgpack_reader.c",
    "src/mlkem.c",
    "src/randombytes.c",
    "vendor/PQClean/common/fips202.c",
    f"{PQ768}/cbd.c",
    f"{PQ768}/indcpa.c",
    f"{PQ768}/kem.c",
    f"{PQ768}/ntt.c",
    f"{PQ768}/poly.c",
    f"{PQ768}/polyvec.c",
    f"{PQ768}/reduce.c",
    f"{PQ768}/symmetric-shake.c",
    f"{PQ768}/verify.c",
]

# Order matches binding.gyp: PQClean common must precede include/ (minimal fips202.h vs PQClean).
INCLUDE = [
    "vendor/PQClean/common",
    "vendor/PQClean/crypto_kem/ml-kem-768/clean",
    "include",
    "MSGPACK-C/include",
]


def extra_compile_args() -> list[str]:
    if sys.platform == "win32":
        return ["/std:c11", "/O2", "/W3"]
    return ["-std=c11", "-O2", "-fvisibility=hidden", "-Wall", "-Wextra"]


def define_macros() -> list[tuple[str, str | None]]:
    if sys.platform == "win32":
        return [("_CRT_SECURE_NO_WARNINGS", None)]
    return []


ext = Extension(
    "fips203_tunnel_native._fips203",
    sources=SOURCES,
    include_dirs=INCLUDE,
    extra_compile_args=extra_compile_args(),
    define_macros=define_macros(),
)

setup(ext_modules=[ext])
