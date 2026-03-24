{
  "targets": [
    {
      "target_name": "fips203_native",
      "sources": [
        "src/node_binding.c",
        "src/fips203_frame.c",
        "src/fips203_msgpack.c",
        "MSGPACK-C/src/msgpack.c",
        "MSGPACK-C/src/msgpack_reader.c",
        "src/mlkem.c",
        "src/randombytes.c",
        "vendor/PQClean/common/fips202.c",
        "vendor/PQClean/crypto_kem/ml-kem-768/clean/cbd.c",
        "vendor/PQClean/crypto_kem/ml-kem-768/clean/indcpa.c",
        "vendor/PQClean/crypto_kem/ml-kem-768/clean/kem.c",
        "vendor/PQClean/crypto_kem/ml-kem-768/clean/ntt.c",
        "vendor/PQClean/crypto_kem/ml-kem-768/clean/poly.c",
        "vendor/PQClean/crypto_kem/ml-kem-768/clean/polyvec.c",
        "vendor/PQClean/crypto_kem/ml-kem-768/clean/reduce.c",
        "vendor/PQClean/crypto_kem/ml-kem-768/clean/symmetric-shake.c",
        "vendor/PQClean/crypto_kem/ml-kem-768/clean/verify.c"
      ],
      "include_dirs": [
        "vendor/PQClean/common",
        "vendor/PQClean/crypto_kem/ml-kem-768/clean",
        "include",
        "MSGPACK-C/include"
      ],
      "conditions": [
        [
          "OS!='win'",
          {
            "cflags": ["-fvisibility=hidden", "-Wall", "-Wextra", "-O2", "-std=c11"]
          }
        ],
        [
          "OS=='win'",
          {
            "msvs_settings": {
              "VCCLCompilerTool": {
                "AdditionalOptions": ["/std:c11", "/W3"],
                "ExceptionHandling": 0
              }
            },
            "defines": ["_CRT_SECURE_NO_WARNINGS"]
          }
        ],
        [
          "OS=='mac'",
          {
            "xcode_settings": {
              "GCC_SYMBOLS_PRIVATE_EXTERN": "YES",
              "CLANG_CXX_LIBRARY": "libc++"
            }
          }
        ]
      ]
    }
  ]
}
