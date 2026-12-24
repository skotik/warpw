/* Configuration: two formats (wireproxy-style and AmneziaWG-style), auto-detect;
 * [fallback] section; warpscout report parser. */
#ifndef WARPW_CONFIG_H
#define WARPW_CONFIG_H

#include <stddef.h>
#include <stdint.h>

#define WARPW_MAX_TPL_SEGS   8
#define WARPW_MAX_SEG_BYTES  1400
#define WARPW_MAX_TPL_BYTES  1400
#define WARPW_MAX_ENDPOINTS  1024

#define WARPW_DEFAULT_MTU    1280  /* safe default for narrow-MTU networks */
#define WARPW_MAX_MTU        1420  /* WireGuard maximum */

/* Value range "a" or "a-b" (AWG v3 header / timing parameters) */
struct awg_range {
    uint32_t lo, hi;
};

/* Junk packet template segment (I1..I5):
 *   <b 0xHEX> - literal bytes, <r N> - N random bytes, <t> - 4-byte big-endian
 *   unix time, <rc N>/<rd N> - N random ASCII letters/digits,
 *   <dz N> - N zero bytes, <d>/<ds> - no output for signature packets. */
enum tpl_kind {
    TK_LIT, TK_RAND, TK_TS, TK_RCHARS, TK_RDIGITS, TK_ZEROS
};

struct tpl_seg {
    int kind;                /* enum tpl_kind */
    size_t len;              /* for rnd/rc/rd/zeros: how many bytes */
    uint8_t data[WARPW_MAX_SEG_BYTES];
};

struct junk_tpl {
    int nseg;
    struct tpl_seg seg[WARPW_MAX_TPL_SEGS];
    size_t maxlen;           /* maximum expanded template length */
};

struct warpw_cfg {
    char socks_bind[72];     /* "ip:port" */
    char http_bind[72];
    char addr[64];           /* Address from [Interface]: first IPv4 entry */
    char addr_v6[64];        /* Address: first IPv6 entry (optional) */
    char privkey_b64[64];
    char pubkey_b64[64];
    char endpoint[128];      /* ip:port from [Peer] */
    char dns_v4[4][40];      /* up to 4 IPv4 servers */
    char dns_v6[4][64];      /* up to 4 IPv6 servers */
    int  dns_n;
    int  dns6_n;
    int  mtu;                /* 0 = use WARPW_DEFAULT_MTU */
    int  mtu_from_cfg;       /* 1 - MTU was set in config */
    int  jc, jmin, jmax;
    int  keepalive;          /* PersistentKeepalive, 0 = default 25 */

    /* AWG v3 parameters (wireproxy-awg / amneziawg-go v3 compatible) */
    int  s_pad[4];           /* S1..S4: random prefix bytes before each message */
    struct awg_range h[4];   /* H1..H4: header value ranges (defaults 1..4) */
    uint8_t hpk[32];         /* HeaderProtectionKey (raw, after base64 decode) */
    int  hpk_set;
    uint8_t psk[32];         /* PresharedKey (raw, after base64 decode) */
    int  psk_set;
    int  rekey_after_min;    /* min of RekeyAfterTime range, 0 = WG default */
    int  reject_after_min;   /* min of RejectAfterTime range, 0 = WG default */

    struct junk_tpl tpl[5];  /* I1..I5 */
    int  tpl_n;

    int  awg_style;          /* 1 - AWG keys found (S1..S4/H1..H4/...) */

    /* [fallback] */
    int  fb_enabled;
    int  fb_time_min;        /* window, minutes */
    int  fb_count;           /* errors required to switch */
    char fb_file[256];
    int  fb_speed_only;      /* 1 - only lines with measured speed */
    char fb_dnsname[128];    /* liveness probe: this name is resolved through
                              * the tunnel on the keepalive timer; an answer
                              * means the tunnel path works */
};

/* Parsed warpscout report entry list */
struct ep_list {
    struct { char ip[46]; uint16_t port; } *v;
    int n;
};

int  cfg_load(const char *path, struct warpw_cfg *cfg);        /* 0 = ok */
int  cfg_parse_report(const char *path, int speed_only, struct ep_list *out); /* 0 = ok */
void cfg_free_ep_list(struct ep_list *l);

/* "ip:port" (or "host:port") -> ip/host string + port */
int  cfg_parse_bind(const char *s, char *ip, size_t iplen, int *port);

/* "[v6addr]:port" -> v6 string + port, for HTTP CONNECT/absolute URI targets */
int  cfg_parse_bind6(const char *s, char *ip6, size_t ip6len, int *port);

#endif
