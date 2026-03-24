# Optional: build without CMake. Uses C23 to match CMakeLists.txt.
CC     ?= clang
CFLAGS ?= -std=c23 -Wall -Wextra -Wpedantic -Iinclude
BUILD  := build

LIB_SOURCES := src/msgpack.c src/msgpack_reader.c
TEST_FULL_SOURCES := tests/framework.c tests/suite_unit.c tests/suite_roundtrip.c \
	tests/suite_limits.c tests/suite_security.c tests/test_main.c

.PHONY: all lib msgpack_test_full load_verify clean

all: lib msgpack_test_full load_verify

lib: $(BUILD)/libmsgpack.a

$(BUILD)/libmsgpack.a: $(BUILD)/msgpack.o $(BUILD)/msgpack_reader.o
	ar rcs $@ $^

$(BUILD)/msgpack.o: src/msgpack.c | $(BUILD)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD)/msgpack_reader.o: src/msgpack_reader.c | $(BUILD)
	$(CC) $(CFLAGS) -c $< -o $@

msgpack_test_full: $(BUILD)/msgpack_test_full

$(BUILD)/msgpack_test_full: $(BUILD)/libmsgpack.a \
	$(BUILD)/framework.o $(BUILD)/suite_unit.o $(BUILD)/suite_roundtrip.o \
	$(BUILD)/suite_limits.o $(BUILD)/suite_security.o $(BUILD)/test_main.o
	$(CC) $(CFLAGS) -I$(BUILD) -o $@ $(filter %.o,$^) $(BUILD)/libmsgpack.a

$(BUILD)/framework.o: tests/framework.c | $(BUILD)
	$(CC) $(CFLAGS) -Itests -c $< -o $@

$(BUILD)/suite_unit.o: tests/suite_unit.c | $(BUILD)
	$(CC) $(CFLAGS) -Itests -c $< -o $@

$(BUILD)/suite_roundtrip.o: tests/suite_roundtrip.c | $(BUILD)
	$(CC) $(CFLAGS) -Itests -c $< -o $@

$(BUILD)/suite_limits.o: tests/suite_limits.c | $(BUILD)
	$(CC) $(CFLAGS) -Itests -c $< -o $@

$(BUILD)/suite_security.o: tests/suite_security.c | $(BUILD)
	$(CC) $(CFLAGS) -Itests -c $< -o $@

$(BUILD)/test_main.o: tests/test_main.c | $(BUILD)
	$(CC) $(CFLAGS) -Itests -c $< -o $@

load_verify: $(BUILD)/load_verify

$(BUILD)/load_verify: $(BUILD)/load_verify.o $(BUILD)/libmsgpack.a
	$(CC) $(CFLAGS) -o $@ $(BUILD)/load_verify.o $(BUILD)/libmsgpack.a

$(BUILD)/load_verify.o: tests/load_verify.c | $(BUILD)
	$(CC) $(CFLAGS) -Itests -c $< -o $@

$(BUILD):
	mkdir -p $(BUILD)

clean:
	rm -rf $(BUILD)
