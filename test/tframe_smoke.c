/* Optional: cc -O2 -Iinclude -Ivendor/PQClean/common -o tframe_smoke test/tframe_smoke.c src/fips203_frame.c vendor/PQClean/common/fips202.c */
#include "../include/fips203_frame.h"
#include <string.h>

int main(void) {
    fips203_tunnel_session_core_t s;
    memset(&s, 0, sizeof(s));
    memset(s.txe, 0x42, 32);
    memset(s.txm, 0x43, 32);
    memcpy(s.rxe, s.txe, 32);
    memcpy(s.rxm, s.txm, 32);
    memset(s.txb, 0x44, 12);
    memcpy(s.rxb, s.txb, 12);
    uint8_t p[] = {1, 2, 3, 4, 5};
    uint8_t w[FIPS203_TUNNEL_MAX_WIRE];
    uint32_t wl = 0;
    if (fips203_frame_seal(&s, p, (uint32_t)sizeof p, w, sizeof w, &wl) != 0) return 2;
    uint8_t out[FIPS203_TUNNEL_MAX_MSG];
    uint32_t ol = 0;
    if (fips203_frame_open(&s, w, wl, out, &ol) != 0) return 3;
    return (ol == sizeof p && memcmp(out, p, sizeof p) == 0) ? 0 : 4;
}
