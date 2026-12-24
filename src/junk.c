/* AWG packets sent before a handshake initiation:
 * 1. signature packets I1..I5 built from config templates (I1 first);
 * 2. Jc junk packets of random size [Jmin..Jmax-1].
 * Order matches the reference implementation (signature packets first, then
 * junk, then the handshake initiation). All junk bytes go to the same
 * endpoint via the UDP socket; the peer silently drops them, they only
 * precede the real handshake on the wire. */
#include "junk.h"
#include "log.h"
#include "oscompat.h"

#ifndef _WIN32
#include <arpa/inet.h>
#include <sys/socket.h>
#endif

#include <string.h>
#include <time.h>

extern void wireguard_random_bytes(void *bytes, size_t size); /* platform */

static const char chars52[53] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
static const char digits10[11] = "0123456789";

static int send_buf(int fd, const uint8_t *buf, size_t len,
                    const struct sockaddr_in *sa)
{
    return sendto(fd, buf, len, 0, (const struct sockaddr *)sa, sizeof(*sa)) == (ssize_t)len ? 0 : -1;
}

static void put32be(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static void junk_random(uint8_t *buf, size_t len)
{
    wireguard_random_bytes(buf, len);
}

/* Expand one I-template into buf. Returns the length (0 if the template
 * expands to nothing, e.g. only <d>/<ds> segments). */
static size_t tpl_expand(const struct junk_tpl *tpl, uint8_t *buf, size_t cap)
{
    size_t off = 0;
    for (int s = 0; s < tpl->nseg; s++) {
        const struct tpl_seg *seg = &tpl->seg[s];
        size_t n = seg->len;
        if (seg->kind == TK_LIT) {
            if (off + n > cap) break;
            memcpy(buf + off, seg->data, n);
            off += n;
        } else if (seg->kind == TK_RAND || seg->kind == TK_ZEROS) {
            if (off + n > cap) break;
            if (seg->kind == TK_RAND) junk_random(buf + off, n);
            else memset(buf + off, 0, n);
            off += n;
        } else if (seg->kind == TK_TS) {
            if (off + 4 > cap) break;
            put32be(buf + off, (uint32_t)time(NULL));
            off += 4;
        } else if (seg->kind == TK_RCHARS || seg->kind == TK_RDIGITS) {
            const char *tab = (seg->kind == TK_RCHARS) ? chars52 : digits10;
            int mod = (seg->kind == TK_RCHARS) ? 52 : 10;
            if (off + n > cap) break;
            uint8_t tmp[WARPW_MAX_SEG_BYTES];
            size_t done = 0;
            while (done < n) {
                size_t chunk = n - done;
                if (chunk > sizeof(tmp)) chunk = sizeof(tmp);
                junk_random(tmp, chunk);
                for (size_t i = 0; i < chunk; i++)
                    buf[off + done + i] = (uint8_t)tab[tmp[i] % mod];
                done += chunk;
            }
            off += n;
        }
        /* TK content-dependent tags (<d>/<ds>) produce no bytes here */
    }
    return off;
}

void junk_send_before_handshake(int fd, const struct warpw_cfg *cfg,
                                const char *ip, uint16_t port)
{
    static uint8_t buf[WARPW_MAX_TPL_BYTES + 8];
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    if (inet_pton(AF_INET, ip, &sa.sin_addr) != 1) return;
    if (!cfg->jc && !cfg->tpl_n) return;

    /* 1. signature packets I1..I5 (in order, I1 first) */
    for (int t = 0; t < cfg->tpl_n; t++) {
        size_t n = tpl_expand(&cfg->tpl[t], buf, sizeof(buf));
        if (n && send_buf(fd, buf, n, &sa) < 0)
            logf_w(LOG_D, "signature packet sendto failed (fd=%d)", fd);
    }

    /* 2. Jc junk packets of random length [Jmin..Jmax-1] */
    for (int i = 0; i < cfg->jc; i++) {
        size_t len;
        if (cfg->jmax > cfg->jmin) {
            uint32_t rl[1];
            wireguard_random_bytes(rl, sizeof(rl));
            len = (size_t)cfg->jmin + (rl[0] % (uint32_t)(cfg->jmax - cfg->jmin));
        } else {
            len = (size_t)cfg->jmin;
        }
        if (len == 0) continue;
        wireguard_random_bytes(buf, len);
        if (send_buf(fd, buf, len, &sa) < 0)
            logf_w(LOG_D, "junk sendto failed (fd=%d)", fd);
    }
}
