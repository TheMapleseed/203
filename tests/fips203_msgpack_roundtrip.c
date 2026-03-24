/* Pack → MsgPack bytes → decode_string_only must match original ASCII (exact). */
#include "fips203_frame.h"
#include "fips203_msgpack.h"
#include <stdio.h>
#include <string.h>

static int fail(const char *msg) {
    fprintf(stderr, "FAIL: %s\n", msg);
    return 1;
}

static int check_roundtrip(const char *line) {
    uint8_t packed[FIPS203_TUNNEL_MAX_MSG + 64];
    size_t plen = 0;
    const uint8_t *u = (const uint8_t *)line;
    size_t ulen = strlen(line);
    if (fips203_msgpack_pack_line(u, ulen, packed, sizeof(packed), &plen) != 0) return fail("pack_line");

    char out[FIPS203_TUNNEL_MAX_MSG + 64];
    size_t olen = 0;
    if (fips203_msgpack_decode_string_only(packed, plen, out, sizeof(out), &olen) != 0) return fail("decode_string_only");

    if (olen != ulen || memcmp(out, line, ulen) != 0) return fail("payload mismatch after roundtrip");
    return 0;
}

int main(void) {
    if (check_roundtrip("hello") != 0) return 1;
    if (check_roundtrip("a\"b\\c") != 0) return 1;
    if (check_roundtrip("") != 0) return 1;
    /* format_decoded would quote/escape; string path must stay raw */
    if (check_roundtrip("say \"hi\"") != 0) return 1;
    fprintf(stderr, "ok fips203_msgpack roundtrip\n");
    return 0;
}
