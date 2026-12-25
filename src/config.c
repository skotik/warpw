/* Config parsing (wireproxy- and AWG-style) + warpscout report parser.
 * malloc only at startup (report data), never at runtime. */
#include "config.h"
#include "log.h"
#include "oscompat.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef _WIN32
#include <arpa/inet.h>
#endif

#define CFG_MAX_FILE (96 * 1024)

static void str_trim(char *s)
{
    size_t n;
    char *p = s;
    while (*p && isspace((unsigned char)*p)) p++;
    if (p != s) memmove(s, p, strlen(p) + 1);
    n = strlen(s);
    while (n && isspace((unsigned char)s[n - 1])) s[--n] = 0;
}

/* "127.0.0.1:10666" or "example.com:80" -> ip/host string + port */
int cfg_parse_bind(const char *s, char *ip, size_t iplen, int *port)
{
    const char *colon = strrchr(s, ':');
    if (!colon || colon == s) return -1;
    /* do not treat "[v6]:port" here (brackets) */
    if (s[0] == '[') return -1;
    size_t ilen = (size_t)(colon - s);
    if (ilen + 1 > iplen) return -1;
    memcpy(ip, s, ilen);
    ip[ilen] = 0;
    *port = atoi(colon + 1);
    return (*port > 0 && *port < 65536) ? 0 : -1;
}

/* "[2001:db8::1]:443" -> v6 string + port */
int cfg_parse_bind6(const char *s, char *ip6, size_t ip6len, int *port)
{
    const char *close_b = strrchr(s, ']');
    if (!close_b || s[0] != '[') return -1;
    size_t ilen = (size_t)(close_b - s - 1);
    if (ilen == 0 || ilen + 1 > ip6len) return -1;
    memcpy(ip6, s + 1, ilen);
    ip6[ilen] = 0;
    if (close_b[1] != ':') return -1;
    *port = atoi(close_b + 2);
    return (*port > 0 && *port < 65536) ? 0 : -1;
}

/* Decode base64 (standard alphabet, padding optional) into out.
 * Returns the number of decoded bytes or -1. */
static int b64_decode(const char *in, uint8_t *out, size_t outcap)
{
    static const signed char T[256] = {
        ['A'] = 0,  ['B'] = 1,  ['C'] = 2,  ['D'] = 3,  ['E'] = 4,
        ['F'] = 5,  ['G'] = 6,  ['H'] = 7,  ['I'] = 8,  ['J'] = 9,
        ['K'] = 10, ['L'] = 11, ['M'] = 12, ['N'] = 13, ['O'] = 14,
        ['P'] = 15, ['Q'] = 16, ['R'] = 17, ['S'] = 18, ['T'] = 19,
        ['U'] = 20, ['V'] = 21, ['W'] = 22, ['X'] = 23, ['Y'] = 24,
        ['Z'] = 25, ['a'] = 26, ['b'] = 27, ['c'] = 28, ['d'] = 29,
        ['e'] = 30, ['f'] = 31, ['g'] = 32, ['h'] = 33, ['i'] = 34,
        ['j'] = 35, ['k'] = 36, ['l'] = 37, ['m'] = 38, ['n'] = 39,
        ['o'] = 40, ['p'] = 41, ['q'] = 42, ['r'] = 43, ['s'] = 44,
        ['t'] = 45, ['u'] = 46, ['v'] = 47, ['w'] = 48, ['x'] = 49,
        ['y'] = 50, ['z'] = 51, ['0'] = 52, ['1'] = 53, ['2'] = 54,
        ['3'] = 55, ['4'] = 56, ['5'] = 57, ['6'] = 58, ['7'] = 59,
        ['8'] = 60, ['9'] = 61, ['+'] = 62, ['/'] = 63,
    };
    size_t n = 0;
    uint32_t acc = 0;
    int bits = 0;
    for (; *in; in++) {
        if (*in == '=' || *in == '\n' || *in == '\r') continue;
        signed char v = T[(unsigned char)*in];
        if (v < 0) return -1;
        acc = (acc << 6) | (uint32_t)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (n >= outcap) return -1;
            out[n++] = (uint8_t)(acc >> bits);
        }
    }
    return (int)n;
}

/* "a" or "a-b" (uint32 values) */
static int parse_range(const char *v, struct awg_range *r)
{
    const char *dash = strchr(v, '-');
    if (!dash) {
        char *end = NULL;
        unsigned long x = strtoul(v, &end, 10);
        if (!end || *end || end == v || x > 0xFFFFFFFFul) return -1;
        r->lo = r->hi = (uint32_t)x;
        return 0;
    }
    char tmp[24];
    size_t l = (size_t)(dash - v);
    if (l == 0 || l >= sizeof(tmp)) return -1;
    memcpy(tmp, v, l);
    tmp[l] = 0;
    char *end = NULL;
    unsigned long lo = strtoul(tmp, &end, 10);
    if (!end || *end) return -1;
    unsigned long hi = strtoul(dash + 1, &end, 10);
    if (!end || *end || end == dash + 1) return -1;
    if (lo > 0xFFFFFFFFul || hi > 0xFFFFFFFFul || lo > hi) return -1;
    r->lo = (uint32_t)lo;
    r->hi = (uint32_t)hi;
    return 0;
}

/* Template "<b 0x...> <r N> <t> <rc N> <rd N> <dz N> <d> <ds>":
 * bytes outside tokens are treated as ASCII literals */
static int parse_tpl(const char *v, struct junk_tpl *tpl)
{
    int seg = 0;
    size_t total = 0;
    const char *p = v;
    memset(tpl, 0, sizeof(*tpl));

    while (*p) {
        if (*p == '<') {
            const char *end = strchr(p, '>');
            if (!end) return -1;
            size_t tl = (size_t)(end - p - 1);
            char tok[1300];
            if (tl >= sizeof(tok)) return -1;
            memcpy(tok, p + 1, tl);
            tok[tl] = 0;
            /* trim leading spaces of the argument part */
            const char *arg = tok + 1;
            while (*arg == ' ') arg++;
            if (tok[0] == 'b' && (tok[1] == ' ' || tok[1] == 0)) {
                /* <b 0xHEX> */
                const char *hex = arg;
                if (!strncmp(hex, "0x", 2) || !strncmp(hex, "0X", 2)) hex += 2;
                size_t hl = strlen(hex);
                if (hl % 2) return -1;
                if (seg >= WARPW_MAX_TPL_SEGS) return -1;
                size_t bl = hl / 2;
                if (bl > WARPW_MAX_SEG_BYTES) return -1;
                for (size_t i = 0; i < bl; i++) {
                    char byte[3] = { hex[2 * i], hex[2 * i + 1], 0 };
                    tpl->seg[seg].data[i] = (uint8_t)strtol(byte, NULL, 16);
                }
                tpl->seg[seg].kind = TK_LIT;
                tpl->seg[seg].len = bl;
                seg++;
                total += bl;
            } else if (tok[0] == 'r' && tok[1] == 'c') {
                int n = atoi(tok + 2);
                if (n < 0 || n > WARPW_MAX_TPL_BYTES) return -1;
                if (seg >= WARPW_MAX_TPL_SEGS) return -1;
                tpl->seg[seg].kind = TK_RCHARS;
                tpl->seg[seg].len = (size_t)n;
                seg++;
                total += (size_t)n;
            } else if (tok[0] == 'r' && tok[1] == 'd' && tok[2] != 'z') {
                int n = atoi(tok + 2);
                if (n < 0 || n > WARPW_MAX_TPL_BYTES) return -1;
                if (seg >= WARPW_MAX_TPL_SEGS) return -1;
                tpl->seg[seg].kind = TK_RDIGITS;
                tpl->seg[seg].len = (size_t)n;
                seg++;
                total += (size_t)n;
            } else if (tok[0] == 'r' && (tok[1] == ' ' || tok[1] == 0)) {
                int n = atoi(arg);
                if (n < 0 || n > WARPW_MAX_TPL_BYTES) return -1;
                if (seg >= WARPW_MAX_TPL_SEGS) return -1;
                tpl->seg[seg].kind = TK_RAND;
                tpl->seg[seg].len = (size_t)n;
                seg++;
                total += (size_t)n;
            } else if (tok[0] == 't' && (tok[1] == ' ' || tok[1] == 0)) {
                if (seg >= WARPW_MAX_TPL_SEGS) return -1;
                tpl->seg[seg].kind = TK_TS;
                tpl->seg[seg].len = 4;
                seg++;
                total += 4;
            } else if (tok[0] == 'd' && tok[1] == 'z') {
                int n = atoi(tok + 2);
                if (n < 0 || n > WARPW_MAX_TPL_BYTES) return -1;
                if (seg >= WARPW_MAX_TPL_SEGS) return -1;
                tpl->seg[seg].kind = TK_ZEROS;
                tpl->seg[seg].len = (size_t)n;
                seg++;
                total += (size_t)n;
            } else if (tok[0] == 'd') {
                /* <d>/<ds>: content-dependent tags, produce no bytes for
                 * signature packets (the source message is not available) */
            } else {
                return -1;
            }
            p = end + 1;
        } else {
            /* literal text up to the next '<' */
            const char *q = strchr(p, '<');
            if (!q) q = p + strlen(p);
            size_t l = (size_t)(q - p);
            if (l) {
                if (seg >= WARPW_MAX_TPL_SEGS) return -1;
                if (l > WARPW_MAX_SEG_BYTES) return -1;
                memcpy(tpl->seg[seg].data, p, l);
                tpl->seg[seg].kind = TK_LIT;
                tpl->seg[seg].len = l;
                seg++;
                total += l;
            }
            p = q;
        }
    }
    if (seg == 0 || total == 0 || total > WARPW_MAX_TPL_BYTES) return -1;
    tpl->nseg = seg;
    tpl->maxlen = total;
    return 0;
}

/* Find value for key (case-insensitive) in a "Key = Value" line */
static int kv_split(char *line, char **key, char **val)
{
    char *eq = strchr(line, '=');
    if (!eq) return -1;
    *eq = 0;
    *key = line;
    *val = eq + 1;
    str_trim(*key);
    str_trim(*val);
    return **key && **val ? 0 : -1;
}

/* DNS name for the liveness probe: letters, digits, dots, hyphens,
 * underscores; 1..127 bytes; must not be an IP literal (the probe has to
 * produce a real DNS query) */
static int check_dnsname(const char *s)
{
    size_t n = strlen(s);
    if (n == 0 || n >= 128) return -1;
    {
        struct in_addr probe;
        if (inet_pton(AF_INET, s, &probe) == 1) return -1; /* v4 literal */
    }
    for (size_t i = 0; i < n; i++) {
        char ch = s[i];
        if (ch != '.' && ch != '-' && ch != '_' &&
            !(ch >= 'a' && ch <= 'z') && !(ch >= 'A' && ch <= 'Z') &&
            !(ch >= '0' && ch <= '9'))
            return -1;
    }
    return 0;
}

static int kv_is(const char *key, const char *name)
{
    while (*key && *name) {
        if (tolower((unsigned char)*key) != tolower((unsigned char)*name)) return 0;
        key++; name++;
    }
    return *key == *name;
}

/* Defaults */
static void cfg_defaults(struct warpw_cfg *c)
{
    memset(c, 0, sizeof(*c));
    strcpy(c->socks_bind, "127.0.0.1:1080");
    c->mtu = 0;
    c->jc = 0; c->jmin = 0; c->jmax = 0;
    c->keepalive = 0;
    /* H1..H4 defaults are the plain WireGuard message types (like the
     * reference implementation: 1, 2, 3, 4) */
    for (int i = 0; i < 4; i++) {
        c->h[i].lo = (uint32_t)(i + 1);
        c->h[i].hi = (uint32_t)(i + 1);
    }
    c->fb_time_min = 10;
    c->fb_count = 5;
    c->fb_speed_only = 0;
}

/* Extract an IPv4 address and port from "ip:port" */
static int parse_endpoint(const char *s, char *ip, size_t iplen, int *port)
{
    return cfg_parse_bind(s, ip, iplen, port);
}

int cfg_load(const char *path, struct warpw_cfg *c)
{
    char resolved[1024];
    snprintf(resolved, sizeof(resolved), "%s", path);

    FILE *f = fopen(resolved, "rb");
#ifdef _WIN32
    if (!f && path[0] && !strchr(path, ':') && path[0] != '\\' && path[0] != '/') {
        /* relative name: also look next to the executable. Covers launching
         * from a shortcut, "Open with" or a console whose working directory
         * is not the config directory - the usual cause of the "file not
         * found" confusion on Windows ("./file.conf" works, "file.conf"
         * does not). */
        char exedir[900];
        if (x_exedir(exedir, sizeof(exedir)) == 0) {
            char try_path[1024];
            snprintf(try_path, sizeof(try_path), "%s/%s", exedir, path);
            FILE *f2 = fopen(try_path, "rb");
            if (f2) {
                f = f2;
                snprintf(resolved, sizeof(resolved), "%s", try_path);
                logf_w(LOG_I, "config found next to the executable: %s", resolved);
            }
        }
    }
#endif
    if (!f) {
        char cwd[900];
        if (x_cwd(cwd, sizeof(cwd)) == 0)
            logf_w(LOG_E, "cannot open config '%s' (current directory: %s)", path, cwd);
        else
            logf_w(LOG_E, "cannot open config '%s'", path);
        return -1;
    }

    static char buf[CFG_MAX_FILE + 1];
    size_t n = fread(buf, 1, CFG_MAX_FILE, f);
    fclose(f);
    buf[n] = 0;
    if (n >= 3 && (unsigned char)buf[0] == 0xEF && (unsigned char)buf[1] == 0xBB && (unsigned char)buf[2] == 0xBF)
        memmove(buf, buf + 3, n - 2); /* UTF-8 BOM */

    cfg_defaults(c);

    char section[32] = "";
    char *save = NULL;
    int have_socks = 0;

    for (char *line = strtok_r(buf, "\r\n", &save); line; line = strtok_r(NULL, "\r\n", &save)) {
        char *s = line;
        str_trim(s);
        if (!*s || *s == '#' || *s == ';') continue;

        if (*s == '[') {
            char *e = strchr(s, ']');
            if (!e) continue;
            size_t l = (size_t)(e - s - 1);
            if (l >= sizeof(section)) l = sizeof(section) - 1;
            memcpy(section, s + 1, l);
            section[l] = 0;
            str_trim(section);
            continue;
        }

        char *key, *val;
        if (kv_split(s, &key, &val)) continue;

        int fb_sec = kv_is(section, "fallback");
        int iface  = kv_is(section, "Interface") || kv_is(section, "wireguard");
        int peer   = kv_is(section, "Peer");
        int sk5    = kv_is(section, "Socks5");
        int http   = kv_is(section, "http");

        if (sk5 && kv_is(key, "BindAddress")) {
            snprintf(c->socks_bind, sizeof(c->socks_bind), "%s", val);
            have_socks = 1;
        } else if (http && kv_is(key, "BindAddress")) {
            snprintf(c->http_bind, sizeof(c->http_bind), "%s", val);
        } else if (sk5 && (kv_is(key, "Username") || kv_is(key, "Password"))) {
            logf_w(LOG_I, "Socks5 auth in config is not supported yet, ignoring");
        } else if (iface && kv_is(key, "Address")) {
            /* comma-separated list: first IPv4 and first IPv6 entries */
            char tmp[256];
            snprintf(tmp, sizeof(tmp), "%s", val);
            char *tok = NULL;
            for (char *d = strtok_r(tmp, ",", &tok); d; d = strtok_r(NULL, ",", &tok)) {
                str_trim(d);
                if (strchr(d, ':')) {
                    if (!c->addr_v6[0])
                        snprintf(c->addr_v6, sizeof(c->addr_v6), "%s", d);
                } else if (!c->addr[0]) {
                    snprintf(c->addr, sizeof(c->addr), "%s", d);
                }
            }
        } else if (iface && kv_is(key, "PrivateKey")) {
            snprintf(c->privkey_b64, sizeof(c->privkey_b64), "%s", val);
        } else if (iface && kv_is(key, "DNS")) {
            /* comma-separated list; keep v4 and v6 addresses separately */
            char *tok = NULL;
            char tmp[256];
            snprintf(tmp, sizeof(tmp), "%s", val);
            for (char *d = strtok_r(tmp, ",", &tok); d; d = strtok_r(NULL, ",", &tok)) {
                str_trim(d);
                if (strchr(d, ':')) {
                    if (c->dns6_n < 4) {
                        snprintf(c->dns_v6[c->dns6_n], sizeof(c->dns_v6[0]), "%s", d);
                        c->dns6_n++;
                    }
                } else if (c->dns_n < 4) {
                    snprintf(c->dns_v4[c->dns_n], sizeof(c->dns_v4[0]), "%s", d);
                    c->dns_n++;
                }
            }
        } else if (iface && kv_is(key, "MTU")) {
            c->mtu = atoi(val);
            c->mtu_from_cfg = 1;
        } else if (iface && kv_is(key, "Jc")) {
            c->jc = atoi(val);
        } else if (iface && kv_is(key, "Jmin")) {
            c->jmin = atoi(val);
        } else if (iface && kv_is(key, "Jmax")) {
            c->jmax = atoi(val);
        } else if (iface && (kv_is(key, "I1") || kv_is(key, "I2") || kv_is(key, "I3") ||
                             kv_is(key, "I4") || kv_is(key, "I5"))) {
            int idx = key[1] - '1'; /* I1..I5 */
            if (idx >= 0 && idx < 5) {
                if (parse_tpl(val, &c->tpl[idx]) == 0) {
                    if (idx + 1 > c->tpl_n) c->tpl_n = idx + 1;
                } else {
                    logf_w(LOG_E, "bad %s template, ignored", key);
                }
            }
        } else if (iface && (kv_is(key, "S1") || kv_is(key, "S2") ||
                             kv_is(key, "S3") || kv_is(key, "S4"))) {
            int idx = key[1] - '1';
            if (idx >= 0 && idx < 4) {
                c->s_pad[idx] = atoi(val);
                if (c->s_pad[idx] < 0) c->s_pad[idx] = 0;
                if (c->s_pad[idx] > 1280) c->s_pad[idx] = 1280;
                c->awg_style = 1;
            }
        } else if (iface && (kv_is(key, "H1") || kv_is(key, "H2") ||
                             kv_is(key, "H3") || kv_is(key, "H4"))) {
            int idx = key[1] - '1';
            if (idx >= 0 && idx < 4) {
                if (parse_range(val, &c->h[idx]) == 0) {
                    c->awg_style = 1;
                } else {
                    logf_w(LOG_E, "bad %s range '%s', ignored", key, val);
                }
            }
        } else if (iface && kv_is(key, "HeaderProtectionKey")) {
            int n = b64_decode(val, c->hpk, sizeof(c->hpk));
            if (n == 32) {
                c->hpk_set = 1;
                c->awg_style = 1;
            } else {
                logf_w(LOG_E, "bad HeaderProtectionKey (need 32 bytes base64), ignored");
            }
        } else if (iface && kv_is(key, "RekeyAfterTime")) {
            struct awg_range r;
            if (parse_range(val, &r) == 0) c->rekey_after_min = (int)r.lo;
        } else if (iface && kv_is(key, "RejectAfterTime")) {
            struct awg_range r;
            if (parse_range(val, &r) == 0) c->reject_after_min = (int)r.lo;
        } else if (iface && kv_is(key, "KeepaliveTimeout")) {
            struct awg_range r;
            if (parse_range(val, &r) == 0 && c->keepalive == 0) {
                c->keepalive = (int)r.lo;
                if (c->keepalive > 600) c->keepalive = 600;
            }
        } else if (iface && (kv_is(key, "ContentPaddingAddition") || kv_is(key, "RekeyTimeout") ||
                             kv_is(key, "MaxHandshakeAttempts") ||
                             kv_is(key, "RandomTrailers") || kv_is(key, "DisableCookies"))) {
            /* accepted, not needed for connectivity */
            c->awg_style = 1;
        } else if (peer && kv_is(key, "PresharedKey")) {
            int n = b64_decode(val, c->psk, sizeof(c->psk));
            if (n == 32) {
                c->psk_set = 1;
            } else if (n != 0) {
                logf_w(LOG_E, "bad PresharedKey (need 32 bytes base64), ignored");
            }
        } else if (peer && kv_is(key, "PublicKey")) {
            snprintf(c->pubkey_b64, sizeof(c->pubkey_b64), "%s", val);
        } else if (peer && kv_is(key, "Endpoint")) {
            snprintf(c->endpoint, sizeof(c->endpoint), "%s", val);
        } else if (peer && kv_is(key, "PersistentKeepalive")) {
            c->keepalive = atoi(val);
        } else if (fb_sec && kv_is(key, "time")) {
            c->fb_time_min = atoi(val);
            c->fb_enabled = 1;
        } else if (fb_sec && kv_is(key, "count")) {
            c->fb_count = atoi(val);
            c->fb_enabled = 1;
        } else if (fb_sec && kv_is(key, "file")) {
            snprintf(c->fb_file, sizeof(c->fb_file), "%s", val);
            c->fb_enabled = 1;
        } else if (fb_sec && kv_is(key, "speed")) {
            c->fb_speed_only = (val[0] == '1') ? 1 : 0;
            c->fb_enabled = 1;
        } else if (fb_sec && kv_is(key, "dnsname")) {
            if (check_dnsname(val) == 0) {
                snprintf(c->fb_dnsname, sizeof(c->fb_dnsname), "%s", val);
                c->fb_enabled = 1;
            } else {
                logf_w(LOG_E, "bad fallback dnsname '%s' (1..127 letters/digits/.-_), ignored", val);
            }
        }
        /* Remaining keys (AllowedIPs etc.) are intentionally ignored */
    }

    /* Validation */
    if (!c->privkey_b64[0]) { logf_w(LOG_E, "no PrivateKey"); return -1; }
    if (!c->pubkey_b64[0])  { logf_w(LOG_E, "no PublicKey");  return -1; }
    if (!c->endpoint[0])    { logf_w(LOG_E, "no Endpoint");   return -1; }
    char ip[64]; int port;
    if (parse_endpoint(c->endpoint, ip, sizeof(ip), &port)) { logf_w(LOG_E, "bad Endpoint"); return -1; }
    if (!have_socks) logf_w(LOG_I, "no [Socks5] section, default %s", c->socks_bind);
    if (!c->addr[0]) strcpy(c->addr, "172.16.0.2/32");
    if (!c->dns_n && !c->dns6_n) { strcpy(c->dns_v4[0], "1.1.1.1"); c->dns_n = 1; }
    if (c->jc < 0) c->jc = 0;
    if (c->jmin < 0) c->jmin = 0;
    if (c->jmax < c->jmin) c->jmax = c->jmin;
    if (c->jmax > 1280) c->jmax = 1280;
    if (c->jc > 128) c->jc = 128;
    if (c->keepalive <= 0) c->keepalive = 25;
    if (c->mtu < 0 || c->mtu > WARPW_MAX_MTU) {
        logf_w(LOG_E, "MTU out of range (1..%d), using default %d",
               WARPW_MAX_MTU, WARPW_DEFAULT_MTU);
        c->mtu = 0;
        c->mtu_from_cfg = 0;
    }
    if (c->fb_time_min <= 0) c->fb_time_min = 10;
    if (c->fb_count <= 0) c->fb_count = 5;

    /* AWG v3 validation (mirrors the reference implementation) */
    for (int i = 0; i < 4; i++) {
        for (int j = i + 1; j < 4; j++) {
            if (c->h[i].lo <= c->h[j].hi && c->h[j].lo <= c->h[i].hi) {
                logf_w(LOG_E, "H%d and H%d ranges overlap", i + 1, j + 1);
                return -1;
            }
        }
    }
    if (c->hpk_set) {
        for (int i = 0; i < 4; i++) {
            if (c->s_pad[i] < 12) {
                logf_w(LOG_E, "S%d must be at least 12 when HeaderProtectionKey is set", i + 1);
                return -1;
            }
        }
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* warpscout report: lines like
 * 192.0.2.10:2408  163ms  163ms  0%  12.7 Mbps  RU  FRA  Frankfurt-am-Main, DE */
int cfg_parse_report(const char *path, int speed_only, struct ep_list *out)
{
    memset(out, 0, sizeof(*out));
    FILE *f = fopen(path, "rb");
    if (!f) { logf_w(LOG_E, "fallback file '%s': cannot open", path); return -1; }

    out->v = malloc(sizeof(*out->v) * WARPW_MAX_ENDPOINTS);
    if (!out->v) { fclose(f); return -1; }

    char line[512];
    int total = 0, with_speed = 0;
    while (fgets(line, sizeof(line), f)) {
        char *s = line;
        str_trim(s);
        if (!*s || *s == '#') continue;
        /* first token must be ip:port */
        char *sp = strpbrk(s, " \t");
        size_t tl = sp ? (size_t)(sp - s) : strlen(s);
        char first[64];
        if (tl >= sizeof(first)) continue;
        memcpy(first, s, tl);
        first[tl] = 0;
        char ip[46]; int port;
        if (cfg_parse_bind(first, ip, sizeof(ip), &port)) continue;
        if (port <= 0 || port > 65535) continue;
        /* does the line carry a measured speed? */
        int has_speed = strstr(s, "Mbps") != NULL;
        if (speed_only && !has_speed) continue;
        if (out->n >= WARPW_MAX_ENDPOINTS) break;
        snprintf(out->v[out->n].ip, sizeof(out->v[0].ip), "%s", ip);
        out->v[out->n].port = (uint16_t)port;
        out->n++;
        total++;
        if (has_speed) with_speed++;
    }
    fclose(f);

    if (speed_only && out->n == 0) {
        /* all lines lack speed - retry without the speed filter;
         * free the first list first (the retry starts over with its own) */
        logf_w(LOG_I, "no endpoints with speed in '%s', retrying without speed filter", path);
        cfg_free_ep_list(out);
        return cfg_parse_report(path, 0, out);
    }
    logf_w(LOG_I, "fallback file '%s': %d endpoints (%d with speed)", path, out->n, with_speed);
    return 0;
}

void cfg_free_ep_list(struct ep_list *l)
{
    free(l->v);
    memset(l, 0, sizeof(*l));
}
