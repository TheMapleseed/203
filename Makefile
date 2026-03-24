# ML-KEM-768 + FIPS203 tunnel — PRIMARY build is bidirectional:
# recv thread (decrypt) + TX thread (encrypt) + bounded plaintext queues (-pthread).
CC ?= cc
CFLAGS ?= -O2 -DNDEBUG -std=c23 -Wall -Wextra -Wpedantic -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE
LDFLAGS ?=
LDLIBS ?=

UNAME_S := $(shell uname -s)
ifeq ($(UNAME_S),Linux)
LDFLAGS += -pie
LDFLAGS += -Wl,-z,relro,-z,now
endif

INCLUDES = -Ivendor/PQClean/common \
	-Ivendor/PQClean/crypto_kem/ml-kem-768/clean \
	-IMSGPACK-C/include \
	-Iinclude

PQCLEAN_COMMON_SRC = vendor/PQClean/common/fips202.c
PQCLEAN_768_SRC = $(wildcard vendor/PQClean/crypto_kem/ml-kem-768/clean/*.c)

MLKEM_CORE_SRC = src/mlkem.c src/randombytes.c $(PQCLEAN_COMMON_SRC) $(PQCLEAN_768_SRC)
MSGPACK_C_SRC = MSGPACK-C/src/msgpack.c MSGPACK-C/src/msgpack_reader.c
FIPS203_MSGPACK_SRC = src/fips203_msgpack.c

all: fips203_tunnel

fips203_tunnel: src/tunnel_main.c src/fips203_frame.c $(FIPS203_MSGPACK_SRC) $(MSGPACK_C_SRC) $(MLKEM_CORE_SRC)
	$(CC) $(CFLAGS) -pthread $(INCLUDES) $^ -o $@ $(LDFLAGS) $(LDLIBS) -pthread

fips203_tunnel_debug: src/tunnel_main.c src/fips203_frame.c $(FIPS203_MSGPACK_SRC) $(MSGPACK_C_SRC) $(MLKEM_CORE_SRC)
	$(CC) -g -O1 -pthread -DTUNNEL_DEBUG=1 -std=c23 -Wall -Wextra -Wpedantic $(INCLUDES) $^ -o $@ $(LDFLAGS) $(LDLIBS) -pthread

# MsgPack pack → decode_string_only roundtrip (no tunnel/crypto).
tests/fips203_msgpack_roundtrip: tests/fips203_msgpack_roundtrip.c $(FIPS203_MSGPACK_SRC) $(MSGPACK_C_SRC)
	$(CC) $(CFLAGS) $(INCLUDES) $^ -o $@

check-msgpack: tests/fips203_msgpack_roundtrip
	./tests/fips203_msgpack_roundtrip

clean:
	rm -f fips203_tunnel fips203_tunnel_debug tests/fips203_msgpack_roundtrip

npm-install:
	npm install

npm-test:
	npm test

pip-install:
	python3 -m pip install -e .

pip-test:
	python3 -m unittest discover -s python/tests -v

.PHONY: all clean check-msgpack fips203_tunnel_debug npm-install npm-test pip-install pip-test

# Same rules plus tunnel_frame_stress.py: use `make -f Makefile.testing …` (see Makefile.testing).
