cmake_minimum_required(VERSION 3.16)
project(msgpack-c VERSION 1.0.0 LANGUAGES C)

set(CMAKE_C_STANDARD 23)
set(CMAKE_C_STANDARD_REQUIRED ON)

if(CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
    add_compile_options(-Wall -Wextra -Wpedantic)
endif()

include_directories(${CMAKE_CURRENT_SOURCE_DIR}/include)

set(MSGPACK_SOURCES
    src/msgpack.c
    src/msgpack_reader.c
)

add_library(msgpack STATIC ${MSGPACK_SOURCES})
set_target_properties(msgpack PROPERTIES
    OUTPUT_NAME "msgpack"
    POSITION_INDEPENDENT_CODE ON
)

add_executable(msgpack_example tests/example.c)
target_link_libraries(msgpack_example msgpack)

add_executable(msgpack_test tests/test_msgpack.c)
target_link_libraries(msgpack_test msgpack)

add_executable(msgpack_test_comprehensive tests/test_comprehensive.c)
target_link_libraries(msgpack_test_comprehensive msgpack)

# Full end-to-end test framework (all suites)
set(MSGPACK_TEST_FULL_SOURCES
    tests/framework.c
    tests/suite_unit.c
    tests/suite_roundtrip.c
    tests/suite_limits.c
    tests/suite_security.c
    tests/test_main.c
)
add_executable(msgpack_test_full ${MSGPACK_TEST_FULL_SOURCES})
target_include_directories(msgpack_test_full PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/tests)
target_link_libraries(msgpack_test_full msgpack)

# Load-verify binary (used by Python load_test.py)
add_executable(load_verify tests/load_verify.c)
target_link_libraries(load_verify msgpack)

enable_testing()
add_test(NAME msgpack_test COMMAND msgpack_test)
add_test(NAME msgpack_test_full COMMAND msgpack_test_full)
add_test(NAME msgpack_test_full_verbose COMMAND msgpack_test_full -v)
