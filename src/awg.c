/* AmneziaWG v3 wire-format support: see awg.h.
 * Includes a compact RFC 7539 ChaCha20 (for the header protection keystream;
 * the WireGuard ChaCha20-Poly1305 in wireguard-lwip uses a different
 * construction and cannot be reused here). */
#include "awg.h"
#include "log.h"

#include <string.h>

struct awg_params g_awg;
uint32_t warpw_rekey_after_time = 0;
uint32_t warpw_reject_after_time = 0;

extern void wireguard_random_bytes(void *bytes, size_t size); /* platform */

static const uint32_t awg_msg_size[4] = {
    AWG_MSG_INITIATION, AWG_MSG_RESPONSE, AWG_MSG_COOKIE, AWG_MSG_TRANSPORT
};

/* ---------------- RFC 7539 ChaCha20 (keystream only) ---------------- */

#define ROL32(v, n) (((v) << (n)) | ((v) >> (32 - (n))))

static void chacha_quarterround(uint32_t *a, uint32_t *b, uint32_t *c, uint32_t *d)
{
    *a += *b; *d ^= *a; *d = ROL32(*d, 16);
    *c += *d; *b ^= *c; *b = ROL32(*b, 12);
    *a += *b; *d ^= *a; *d = ROL32(*d, 8);
    *c += *d; *b ^= *c; *b = ROL32(*b, 7);
}

static void chacha_block(const uint8_t key[32], const uint8_t nonce[12],
                         uint32_t counter, uint8_t out[64])
{
    uint32_t st[16];
    st[0] = 0x61707865u;
    st[1] = 0x3320646eu;
    st[2] = 0x79622d32u;
    st[3] = 0x6b206574u;
    for (int i = 0; i < 8; i++) {
        st[4 + i] = (uint32_t)key[4 * i]
                  | ((uint32_t)key[4 * i + 1] << 8)
                  | ((uint32_t)key[4 * i + 2] << 16)
                  | ((uint32_t)key[4 * i + 3] << 24);
    }
    st[12] = counter;
    st[13] = (uint32_t)nonce[0] | ((uint32_t)nonce[1] << 8)
           | ((uint32_t)nonce[2] << 16) | ((uint32_t)nonce[3] << 24);
    st[14] = (uint32_t)nonce[4] | ((uint32_t)nonce[5] << 8)
           | ((uint32_t)nonce[6] << 16) | ((uint32_t)nonce[7] << 24);
    st[15] = (uint32_t)nonce[8] | ((uint32_t)nonce[9] << 8)
           | ((uint32_t)nonce[10] << 16) | ((uint32_t)nonce[11] << 24);

    uint32_t w[16];
    memcpy(w, st, sizeof(w));
    for (int i = 0; i < 10; i++) {
        chacha_quarterround(&w[0], &w[4], &w[8], &w[12]);
        chacha_quarterround(&w[1], &w[5], &w[9], &w[13]);
        chacha_quarterround(&w[2], &w[6], &w[10], &w[14]);
        chacha_quarterround(&w[3], &w[7], &w[11], &w[15]);
        chacha_quarterround(&w[0], &w[5], &w[10], &w[15]);
        chacha_quarterround(&w[1], &w[6], &w[11], &w[12]);
        chacha_quarterround(&w[2], &w[7], &w[8], &w[13]);
        chacha_quarterround(&w[3], &w[4], &w[9], &w[14]);
    }
    for (int i = 0; i < 16; i++) {
        uint32_t v = w[i] + st[i];
        out[4 * i] = (uint8_t)v;
        out[4 * i + 1] = (uint8_t)(v >> 8);
        out[4 * i + 2] = (uint8_t)(v >> 16);
        out[4 * i + 3] = (uint8_t)(v >> 24);
    }
}

/* XOR buf[off..off+len) with the header-protection keystream. The keystream
 * is indexed from the start of the WG message (keystream byte 0 corresponds
 * to message byte 0); nonce is the first 12 bytes of the prefix padding. */
static void hpk_keystream_xor(const uint8_t nonce[12], uint8_t *buf,
                              size_t off, size_t len)
{
    uint8_t ks[64];
    size_t i = 0;
    while (i < len) {
        uint32_t block = (uint32_t)((off + i) / 64);
        size_t kidx = (off + i) % 64;
        size_t n = 64 - kidx;
        if (n > len - i) n = len - i;
        chacha_block(g_awg.hpk, nonce, block, ks);
        for (size_t j = 0; j < n; j++)
            buf[i + j] ^= ks[kidx + j];
        i += n;
    }
}

/* ---------------- parameters / helpers ---------------- */

void awg_init(const struct warpw_cfg *cfg)
{
    for (int i = 0; i < 4; i++) {
        g_awg.h[i] = cfg->h[i];
        g_awg.s_pad[i] = cfg->s_pad[i];
    }
    if (cfg->hpk_set) {
        memcpy(g_awg.hpk, cfg->hpk, sizeof(g_awg.hpk));
        g_awg.hpk_set = 1;
    } else {
        g_awg.hpk_set = 0;
    }
    warpw_rekey_after_time = (cfg->rekey_after_min > 0) ? (uint32_t)cfg->rekey_after_min : 120;
    warpw_reject_after_time = (cfg->reject_after_min > 0) ? (uint32_t)cfg->reject_after_min : 180;
}

static int range_contains(const struct awg_range *r, uint32_t v)
{
    return r->lo <= v && v <= r->hi;
}

int awg_type_of(uint32_t header_le)
{
    for (int i = 0; i < 4; i++) {
        if (range_contains(&g_awg.h[i], header_le))
            return i + 1;
    }
    return 0;
}

void awg_put_header(void *msg, int canonical_type)
{
    if (canonical_type < 1 || canonical_type > 4) return;
    uint32_t lo = g_awg.h[canonical_type - 1].lo;
    uint32_t hi = g_awg.h[canonical_type - 1].hi;
    uint32_t v = lo;
    if (hi > lo) {
        uint8_t rb[4];
        wireguard_random_bytes(rb, sizeof(rb));
        v += rb[0] % (hi - lo + 1);
    }
    uint8_t *p = (uint8_t *)msg;
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

/* ---------------- TX ---------------- */

size_t awg_wrap_tx(uint8_t *out, size_t outcap,
                   const uint8_t *msg, size_t msglen, int type)
{
    if (type < 1 || type > 4) return 0;
    size_t pad = (size_t)g_awg.s_pad[type - 1];
    if (pad + msglen > outcap) return 0;

    if (pad) wireguard_random_bytes(out, pad);
    memcpy(out + pad, msg, msglen);

    if (g_awg.hpk_set) {
        if (pad < AWG_NONCE_SIZE) return 0; /* validated in config */
        if (type == 4) {
            hpk_keystream_xor(out, out + pad, 0, 16);
        } else {
            hpk_keystream_xor(out, out + pad, 0, msglen);
        }
    }
    return pad + msglen;
}

/* ---------------- RX ---------------- */

int awg_classify_rx(const uint8_t *pkt, size_t len,
                    uint8_t *out, size_t outcap, size_t *outlen)
{
    uint8_t nonce[AWG_NONCE_SIZE];
    uint8_t ks0[64];
    int have_hpk = 0;

    if (g_awg.hpk_set) {
        if (len < AWG_NONCE_SIZE) return 0;
        memcpy(nonce, pkt, AWG_NONCE_SIZE);
        chacha_block(g_awg.hpk, nonce, 0, ks0);
        have_hpk = 1;
    }

    for (int i = 0; i < 4; i++) {
        int type = i + 1;
        size_t pad = (size_t)g_awg.s_pad[i];
        size_t base = awg_msg_size[i];

        if (len < pad + base) continue;

        uint8_t hdr[4];
        memcpy(hdr, pkt + pad, 4);
        if (have_hpk) {
            for (int k = 0; k < 4; k++) hdr[k] ^= ks0[k];
        }
        uint32_t h32 = (uint32_t)hdr[0] | ((uint32_t)hdr[1] << 8)
                     | ((uint32_t)hdr[2] << 16) | ((uint32_t)hdr[3] << 24);
        if (!range_contains(&g_awg.h[i], h32)) continue;

        /* matched - normalize the message:
         * handshake: exact size (random trailers are cut off);
         * transport: everything after the prefix */
        size_t msglen = (type == 4) ? (len - pad) : base;
        if (msglen > outcap) return 0;
        memcpy(out, pkt + pad, msglen);

        if (have_hpk) {
            size_t xlen = (type == 4) ? 16 : msglen;
            if (xlen > msglen) xlen = msglen;
            hpk_keystream_xor(nonce, out, 0, xlen);
        }
        *outlen = msglen;
        return type;
    }
    return 0;
}
