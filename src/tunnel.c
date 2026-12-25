/* Tunnel: lwIP (NO_SYS) + wireguard-lwip + OS UDP socket.
 *
 * Scheme:
 *   - outgoing WG packets go through the patched wireguardif_peer_output /
 *     wireguardif_device_output into warpw_hook_output() -> sendto(udp_fd);
 *     junk packets are sent before each handshake initiation;
 *   - incoming UDP datagrams are read here and passed to
 *     wireguardif_network_rx(netif->state, NULL, pbuf, src, port);
 *   - lwIP timers (WG 400ms, TCP retrans, DNS) are driven by the event loop
 *     through sys_timeouts_sleeptime()/sys_check_timeouts(). */
#include "tunnel.h"
#include "log.h"
#include "junk.h"
#include "fallback.h"
#include "session.h"

#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "lwip/init.h"
#include "lwip/timeouts.h"
#include "lwip/dns.h"
#include "lwip/netif.h"
#include "lwip/udp.h"
#include "lwip/tcp.h"
#include "lwip/ip4.h"
#include "lwip/ip6.h"
#include "lwip/ip6_addr.h"
#include "lwip/ip_addr.h"

#include "wireguardif.h"
#include "awg.h"
#include "oscompat.h"

#ifndef _WIN32
#include <arpa/inet.h>
#include <netdb.h>
#include <strings.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#endif

/* from the patched wireguardif.c */
extern void wireguardif_network_rx(void *arg, struct udp_pcb *pcb,
                                   struct pbuf *p, const ip_addr_t *addr, u16_t port);

static struct netif wg_netif;
static struct warpw_cfg g_cfg;
static int  udp_fd = -1;
static int  tun_epfd = -1;
static int  urandom_fd = -1;
static u8_t peer_index = WIREGUARDIF_INVALID_INDEX;
static uint32_t last_rx_ms = 0;
static char cur_ep_ip[46];
static uint16_t cur_ep_port;
static char cur_ep_str[64];

/* ---------------- platform for lwIP and wireguard ---------------- */

u32_t sys_now(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (u32_t)((uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u);
}

/* Cheap PRNG for lwIP (ISN, DNS txid). WG crypto goes through
 * wireguard_random_bytes() (/dev/urandom), not through LWIP_RAND. */
u32_t warpw_lwip_rand(void)
{
    static u32_t state = 0x9E3779B9u;
    if (!state) state = (u32_t)time(NULL) | 1;
    state ^= state << 13;
    state ^= state >> 17;
    state ^= state << 5;
    return state;
}

uint32_t wireguard_sys_now(void)
{
    return sys_now();
}

void wireguard_random_bytes(void *bytes, size_t size)
{
#ifdef _WIN32
    x_os_random(bytes, size);
#else
    uint8_t *p = (uint8_t *)bytes;
    size_t done = 0;
    if (urandom_fd >= 0 && size) {
        while (done < size) {
            ssize_t r = read(urandom_fd, p + done, size - done);
            if (r <= 0) break;
            done += (size_t)r;
        }
    }
    /* fallback: xorshift from time (only if /dev/urandom is unavailable) */
    for (; done < size; done++) {
        u32_t v = warpw_lwip_rand();
        p[done] = (uint8_t)v;
    }
#endif
}

void wireguard_tai64n_now(uint8_t *output)
{
    struct timespec ts;
    uint64_t seconds, nanos;
    clock_gettime(CLOCK_REALTIME, &ts);
    if (ts.tv_sec < 10) ts.tv_sec = 10; /* broken clock: keep replay monotonic */
    seconds = 0x400000000000000aULL + (uint64_t)ts.tv_sec;
    nanos = (uint64_t)ts.tv_nsec;
    for (int i = 0; i < 8; i++)
        output[i] = (uint8_t)(seconds >> (56 - 8 * i));
    for (int i = 0; i < 4; i++)
        output[8 + i] = (uint8_t)(nanos >> (24 - 8 * i));
}

bool wireguard_is_under_load(void)
{
    return false;
}

/* ---------------- outgoing WG packet hook (patched wireguardif.c) ---------------- */

/* Called from the patched wireguardif.c when the WG server stops answering
 * (unanswered handshake initiations, session reset). Feeds the fallback
 * counter with a server-level failure. */
void warpw_server_unreachable(const char *why)
{
    fb_server_failed(why);
}

/* Called from the patched wireguardif.c when a valid WG session appears
 * (first handshake or any reconnect/rekey that restores the session). */
void warpw_tunnel_established(void)
{
    logf_w(LOG_I, "tunnel connected: session established with %s", cur_ep_str);
}

err_t warpw_hook_output(struct netif *netif, struct pbuf *q,
                        const ip_addr_t *ipaddr, u16_t port)
{
    static uint8_t pktbuf[2048];
    static uint8_t txbuf[2048 + 1280]; /* message + S_n prefix */
    (void)netif;
    if (!q || q->tot_len == 0 || q->tot_len > sizeof(pktbuf)) return ERR_ARG;
    if (!ipaddr) return ERR_ARG;

    pbuf_copy_partial(q, pktbuf, q->tot_len, 0);

    /* canonical WG type from the on-wire header (H ranges are applied at
     * message creation inside the patched wireguard layer) */
    uint32_t h32 = (uint32_t)pktbuf[0] | ((uint32_t)pktbuf[1] << 8)
                 | ((uint32_t)pktbuf[2] << 16) | ((uint32_t)pktbuf[3] << 24);
    int type = awg_type_of(h32);
    if (type < 1 || type > 4) type = pktbuf[0];

    /* junk + signature packets before each handshake initiation.
     * System WG packets are named explicitly in debug; bulk traffic goes
     * to trace (LOG_T) - keepalive is a type-4 message with no payload
     * (32 bytes = transport header only). */
    if (type == 1 /* MESSAGE_HANDSHAKE_INITIATION */) {
        junk_send_before_handshake(udp_fd, &g_cfg, cur_ep_ip, cur_ep_port);
        logf_w(LOG_D, "sending handshake initiation (+junk) to %s:%u", cur_ep_ip, cur_ep_port);
    } else if (type == 4 && q->tot_len == AWG_MSG_TRANSPORT) {
        logf_w(LOG_D, "keepalive sent to %s:%u", cur_ep_ip, cur_ep_port);
    } else if (type == 2) {
        logf_w(LOG_D, "sending handshake response (server rekey) to %s:%u", cur_ep_ip, cur_ep_port);
    } else if (type == 3) {
        logf_w(LOG_D, "sending cookie reply to %s:%u", cur_ep_ip, cur_ep_port);
    }

    /* AWG v3 wire format: random prefix padding + header protection */
    size_t txlen = awg_wrap_tx(txbuf, sizeof(txbuf), pktbuf, (size_t)q->tot_len, type);
    if (!txlen) {
        logf_w(LOG_E, "awg wrap failed for type %d (%zu bytes), packet dropped", type, (size_t)q->tot_len);
        return ERR_ARG;
    }
    if (type == 4 && (size_t)q->tot_len > AWG_MSG_TRANSPORT)
        logf_w(LOG_T, "tx %zu bytes data to %s:%u", txlen, cur_ep_ip, cur_ep_port);

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    sa.sin_addr.s_addr = ip_2_ip4(ipaddr)->addr;
    ssize_t r = sendto(udp_fd, txbuf, txlen, 0,
                       (struct sockaddr *)&sa, sizeof(sa));
    if (r != (ssize_t)txlen) {
        /* hard OS-level send errors (no route, blocked, ...) mean the server
         * endpoint cannot be reached at all - a server-level failure for the
         * fallback counter. EAGAIN/EINTR are transient and not counted. */
        if (r < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
            static uint32_t last_send_err_ms = 0;
            uint32_t now = sys_now();
            if (now - last_send_err_ms >= 10000u) {
                last_send_err_ms = now;
                logf_w(LOG_E, "udp sendto %s:%u: %s", cur_ep_ip, port, strerror(errno));
                warpw_server_unreachable("udp sendto error");
            }
        }
        return ERR_RTE;
    }
    return ERR_OK;
}

/* ---------------- DNS through the tunnel ---------------- */

/* Asynchronous DNS through the tunnel. Returns a slot (>=0) or -1.
 * cb may fire synchronously; on session close - tun_dns_cancel(slot).
 * Cancel does not remove the lwIP request but makes a late cb a no-op.
 * dns_cbargs[slot][2] remembers the queried family for the negative cache. */
static void *dns_cbargs[64][3];

static void dns_log_name(const char *name)
{
    if (g_log_dns) logf_w(LOG_I, "dns: resolving %s", name);
    else logf_w(LOG_D, "dns: resolving %s", name);
}

static void dns_log_result(const char *name, const ip_addr_t *ip)
{
    char b[64];
    if (!ip || ip_addr_isany(ip)) {
        logf_w(LOG_D, "dns: %s -> (failed)", name);
        return;
    }
    if (IP_IS_V6(ip)) {
        if (!inet_ntop(AF_INET6, ip_2_ip6(ip)->addr, b, sizeof(b)))
            snprintf(b, sizeof(b), "(bad-ipv6)");
    } else {
        uint32_t a = ip_2_ip4(ip)->addr;
        snprintf(b, sizeof(b), "%u.%u.%u.%u",
                 (ntohl(a) >> 24) & 0xff, (ntohl(a) >> 16) & 0xff,
                 (ntohl(a) >> 8) & 0xff, ntohl(a) & 0xff);
    }
    logf_w(LOG_D, "dns: %s -> %s", name, b);
}

/* ---------------- DNS cache ----------------
 * One entry per name holds BOTH address families plus a "this family was
 * queried and has no record" flag (negative cache). The entry is written
 * whenever at least one family has an answer; the other slot simply stays
 * empty. This kills the repeated doomed queries for single-family names
 * (an AAAA-only name no longer triggers an A query on every connection).
 * The recorded order (first6) says which family to try first on the next
 * connect: Happy Eyeballs records the family that won the last race,
 * -46/-64 keep the option-fixed order on the session side. Expiry honors
 * the real TTL from the DNS reply (capped); negative results are kept for
 * a fixed short time. 32 entries (~7 KB), LRU. */
extern void warpw_dns_forget(const char *name, u8_t addrtype); /* dns.c patch */
extern u32_t warpw_dns_name_ttl(const char *name, u8_t addrtype);

#define DNS_CACHE_SIZE     32
#define DNS_CACHE_NAMELEN  128   /* longer names simply bypass the cache */
#define DNS_CACHE_TTL_MAX  300   /* seconds, cap of the reply TTL */
#define DNS_CACHE_TTL_DEF  60    /* when the reply carried no usable TTL */
#define DNS_CACHE_NEG_TTL  60    /* "queried, no record" lifetime */

struct dns_cache_entry {
    char      name[DNS_CACHE_NAMELEN];
    ip_addr_t ip4;               /* valid when have4 */
    ip_addr_t ip6;               /* valid when have6 */
    uint8_t   have4, have6;      /* 1 = address known for the family */
    uint8_t   neg4, neg6;        /* 1 = queried, no record */
    uint8_t   first6;            /* recorded order: 1 = IPv6 tried first */
    uint32_t  expires_ms;        /* absolute sys_now() expiry */
    uint32_t  last_ms;           /* last access, LRU stamp */
    uint8_t   used;
};
static struct dns_cache_entry dns_cache[DNS_CACHE_SIZE];

static struct dns_cache_entry *dns_cache_find(const char *name)
{
    uint32_t now = sys_now();
    for (int i = 0; i < DNS_CACHE_SIZE; i++) {
        struct dns_cache_entry *e = &dns_cache[i];
        if (!e->used) continue;
        if (strcasecmp(e->name, name)) continue;
        if ((int32_t)(now - e->expires_ms) >= 0) {
            e->used = 0;    /* expired - drop lazily */
            continue;
        }
        e->last_ms = now;   /* refresh on hit */
        return e;
    }
    return NULL;
}

/* Probe one family without any query: 0 = unknown (query needed),
 * 1 = usable address copied to *out, 2 = known empty (negative cache). */
static int dns_cache_probe(const char *name, int v6, ip_addr_t *out)
{
    struct dns_cache_entry *e = dns_cache_find(name);
    if (!e) return 0;
    if (v6) {
        if (e->have6) { ip_addr_copy(*out, e->ip6); return 1; }
        if (e->neg6) return 2;
    } else {
        if (e->have4) { ip_addr_copy(*out, e->ip4); return 1; }
        if (e->neg4) return 2;
    }
    return 0;
}

/* Find the entry slot for name: the existing one, else a free slot,
 * else evict the least recently used one. */
static struct dns_cache_entry *dns_cache_slot(const char *name)
{
    uint32_t now = sys_now();
    struct dns_cache_entry *e = dns_cache_find(name);
    if (e) return e;
    int victim = -1;
    for (int i = 0; i < DNS_CACHE_SIZE; i++) {
        if (!dns_cache[i].used) { victim = i; break; }
    }
    if (victim < 0) {
        uint32_t max_age = 0;
        for (int i = 0; i < DNS_CACHE_SIZE; i++) {
            uint32_t age = (uint32_t)(now - dns_cache[i].last_ms);
            if (victim < 0 || age >= max_age) { max_age = age; victim = i; }
        }
    }
    if (victim < 0) return NULL;
    e = &dns_cache[victim];
    memset(e, 0, sizeof(*e));
    snprintf(e->name, sizeof(e->name), "%s", name);
    e->used = 1;
    e->last_ms = now;
    return e;
}

/* Remaining TTL (seconds) of the fresh reply for one family */
static uint32_t dns_cache_ttl_of(const char *name, int v6)
{
    uint8_t addrtype = v6 ? LWIP_DNS_ADDRTYPE_IPV6 : LWIP_DNS_ADDRTYPE_IPV4;
    uint32_t ttl = warpw_dns_name_ttl(name, addrtype);
    if (ttl < 10) ttl = DNS_CACHE_TTL_DEF;
    if (ttl > DNS_CACHE_TTL_MAX) ttl = DNS_CACHE_TTL_MAX;
    return ttl;
}

/* Store a fresh address from a real reply (one family; the other keeps
 * its state). A fresh answer clears an older negative flag. */
static void dns_cache_store(const char *name, const ip_addr_t *ip)
{
    if (!name || !ip || ip_addr_isany(ip)) return;
    if (strlen(name) >= DNS_CACHE_NAMELEN) return;
    int v6 = IP_IS_V6(ip) ? 1 : 0;
    struct dns_cache_entry *e = dns_cache_slot(name);
    if (!e) return;
    if (v6) {
        ip_addr_copy(e->ip6, *ip);
        e->have6 = 1;
        e->neg6 = 0;
    } else {
        ip_addr_copy(e->ip4, *ip);
        e->have4 = 1;
        e->neg4 = 0;
    }
    e->expires_ms = sys_now() + dns_cache_ttl_of(name, v6) * 1000u;
    e->last_ms = sys_now();
}

/* Record "queried, no record" so the next lookups skip the family without
 * a query and without waiting for the answer. */
static void dns_cache_store_neg(const char *name, int v6)
{
    if (!name || strlen(name) >= DNS_CACHE_NAMELEN) return;
    struct dns_cache_entry *e = dns_cache_slot(name);
    if (!e) return;
    if (v6) {
        e->have6 = 0;
        e->neg6 = 1;
    } else {
        e->have4 = 0;
        e->neg4 = 1;
    }
    e->expires_ms = sys_now() + DNS_CACHE_NEG_TTL * 1000u;
    e->last_ms = sys_now();
}

/* Recorded try-order for dual-family connects: 4, 6, or 0 = no record */
int tun_dns_order(const char *name)
{
    if (!name) return 0;
    struct dns_cache_entry *e = dns_cache_find(name);
    if (!e) return 0;
    return e->first6 ? 6 : 4;
}

/* Record the family that won the connect race (Happy Eyeballs); the next
 * cached lookups try it first. No-op when the name is not cached. */
void tun_dns_set_order(const char *name, int first_family)
{
    if (!name) return;
    struct dns_cache_entry *e = dns_cache_find(name);
    if (!e) return;
    e->first6 = (first_family == 6) ? 1 : 0;
}

/* lwIP resolver callback: log, cache the answer (or record the negative
 * result), pass it to the user callback. */
static void dns_addr_cb(const char *name, const ip_addr_t *ipaddr, void *callback_arg)
{
    void **args = (void **)callback_arg;
    void (*user_cb)(const char *, void *, void *) = args[0];
    void *user_arg = args[1];
    int v6 = (int)(uintptr_t)args[2];   /* family of the query */
    if (!user_cb) return; /* cancelled */
    args[0] = NULL;       /* one-shot */
    dns_log_result(name, ipaddr);
    if (ipaddr && !ip_addr_isany(ipaddr))
        dns_cache_store(name, ipaddr);
    else
        dns_cache_store_neg(name, v6);
    user_cb(name, (void *)ipaddr, user_arg);
}

/* Same as dns_addr_cb, but the result is NOT stored in the cache -
 * used by the fallback liveness probe. */
static void probe_dns_cb(const char *name, const ip_addr_t *ipaddr, void *callback_arg)
{
    void **args = (void **)callback_arg;
    void (*user_cb)(const char *, void *, void *) = args[0];
    void *user_arg = args[1];
    if (!user_cb) return; /* cancelled */
    args[0] = NULL;       /* one-shot */
    user_cb(name, (void *)ipaddr, user_arg);
}

int tun_resolve_family(const char *name, int want_v6,
                       void (*cb)(const char *name, void *ipaddr_void, void *arg), void *arg)
{
    ip_addr_t addr;
    memset(&addr, 0, sizeof(addr));
    int slot = -1;
    for (int i = 0; i < 64; i++) {
        if (dns_cbargs[i][0] == NULL) { slot = i; break; }
    }
    if (slot < 0) return -1;
    dns_cbargs[slot][0] = (void *)cb;
    dns_cbargs[slot][1] = arg;
    dns_cbargs[slot][2] = (void *)(uintptr_t)(want_v6 ? 1 : 0);

    /* the per-name cache answers without a query when the family is known
     * (1) or known to have no record (2) */
    int pr = dns_cache_probe(name, want_v6, &addr);
    if (pr) {
        dns_cbargs[slot][0] = NULL; /* cb fires now; late cancel = no-op */
        if (pr == 1)
            dns_log_result(name, &addr);
        else
            logf_w(LOG_D, "dns: %s -> (no record, cached)", name);
        cb(name, pr == 1 ? (void *)&addr : NULL, arg);
        return slot | WARPW_DNS_FIRED;
    }

    dns_log_name(name);
    err_t err = dns_gethostbyname_addrtype(name, &addr, dns_addr_cb, dns_cbargs[slot],
                                           want_v6 ? LWIP_DNS_ADDRTYPE_IPV6
                                                   : LWIP_DNS_ADDRTYPE_IPV4);
    if (err == ERR_OK) {
        dns_cbargs[slot][0] = NULL; /* cb already fired */
        dns_log_result(name, &addr);
        dns_cache_store(name, &addr);
        cb(name, (void *)&addr, arg);
        return slot | WARPW_DNS_FIRED;
    }
    if (err == ERR_INPROGRESS) return slot;
    dns_cbargs[slot][0] = NULL;
    return -1;
}

void tun_dns_cancel(int slot)
{
    if (slot >= 0 && slot < 64)
        dns_cbargs[slot][0] = NULL;
}

/* Liveness probe resolve (fallback manager): bypasses both the warpw cache
 * and the lwIP resolver cache, so the query always reaches the DNS server
 * through the tunnel. The result is not cached. */
int tun_probe_dns(const char *name, int want_v6,
                  void (*cb)(const char *name, void *ipaddr_void, void *arg), void *arg)
{
    ip_addr_t addr;
    int slot = -1;
    for (int i = 0; i < 64; i++) {
        if (dns_cbargs[i][0] == NULL) { slot = i; break; }
    }
    if (slot < 0) return -1;
    dns_cbargs[slot][0] = (void *)cb;
    dns_cbargs[slot][1] = arg;

    uint8_t addrtype = want_v6 ? LWIP_DNS_ADDRTYPE_IPV6 : LWIP_DNS_ADDRTYPE_IPV4;
    warpw_dns_forget(name, addrtype);
    logf_w(LOG_D, "fallback probe: dns query for %s (caches bypassed)", name);
    err_t err = dns_gethostbyname_addrtype(name, &addr, probe_dns_cb, dns_cbargs[slot], addrtype);
    if (err == ERR_OK) {
        dns_cbargs[slot][0] = NULL;
        cb(name, (void *)&addr, arg);
        return slot;
    }
    if (err == ERR_INPROGRESS) return slot;
    dns_cbargs[slot][0] = NULL;
    return -1;
}

/* ---------------- dual-family resolve (Happy Eyeballs) ----------------
 * A and AAAA are queried simultaneously. The user callback fires when both
 * queries have settled; if one family already delivered a usable address and
 * the other is still pending after WARPW_HE_DNS_MS, a lwIP grace timer fires
 * the callback with what is available (NULL for the pending family). */

struct dns_dual {
    void (*cb)(const char *name, const void *v4, const void *v6, void *arg);
    void *arg;
    const char *name;        /* caller-owned, valid until cb/cancel */
    ip_addr_t r4, r6;
    uint8_t st4, st6;        /* 0 = pending, 1 = have address, 2 = failed */
    uint8_t fired;
    uint8_t cancelled;
};

static struct dns_dual dns_duals[64];

static void dns_dual_grace(void *arg);
static void dns_dual_fire(struct dns_dual *d)
{
    void (*cb)(const char *, const void *, const void *, void *) = d->cb;
    void *carg = d->arg;
    const char *name = d->name;
    d->fired = 1;
    sys_untimeout(dns_dual_grace, d);
    d->cb = NULL;             /* slot is free again; late lwIP callbacks no-op */
    dns_log_result(name, d->st4 == 1 ? &d->r4 : NULL);
    dns_log_result(name, d->st6 == 1 ? &d->r6 : NULL);
    cb(name, d->st4 == 1 ? (const void *)&d->r4 : NULL,
       d->st6 == 1 ? (const void *)&d->r6 : NULL, carg);
}

/* st: 0 pending, 1 have, 2 failed */
static void dns_dual_check(struct dns_dual *d)
{
    if (d->fired || d->cancelled || !d->cb) return;
    if (!d->st4 || !d->st6) return;
    dns_dual_fire(d);
}

static void dns_dual_grace(void *arg)
{
    struct dns_dual *d = (struct dns_dual *)arg;
    if (d->fired || d->cancelled || !d->cb) return;
    /* one family usable, the other still silent - proceed with what we have */
    if (d->st4 == 1 || d->st6 == 1)
        dns_dual_fire(d);
}

static void dns_dual_cb4(const char *name, const ip_addr_t *ipaddr, void *arg)
{
    struct dns_dual *d = (struct dns_dual *)arg;
    if (!d->cb || d->cancelled) return;
    /* cache the answer even when the session callback has already fired
     * (grace timer) - it feeds the next connect; name comes from lwIP */
    if (ipaddr && !ip_addr_isany(ipaddr)) {
        dns_cache_store(name, ipaddr);
        if (d->fired) return;
        ip_addr_copy(d->r4, *ipaddr);
        d->st4 = 1;
    } else {
        dns_cache_store_neg(name, 0);
        if (d->fired) return;
        d->st4 = 2;
    }
    dns_dual_check(d);
}

static void dns_dual_cb6(const char *name, const ip_addr_t *ipaddr, void *arg)
{
    struct dns_dual *d = (struct dns_dual *)arg;
    if (!d->cb || d->cancelled) return;
    if (ipaddr && !ip_addr_isany(ipaddr)) {
        dns_cache_store(name, ipaddr);
        if (d->fired) return;
        ip_addr_copy(d->r6, *ipaddr);
        d->st6 = 1;
    } else {
        dns_cache_store_neg(name, 1);
        if (d->fired) return;
        d->st6 = 2;
    }
    dns_dual_check(d);
}

int tun_resolve2(const char *name,
                 void (*cb)(const char *name, const void *v4, const void *v6, void *arg),
                 void *arg)
{
    struct dns_dual *d = NULL;
    for (int i = 0; i < 64; i++) {
        if (dns_duals[i].cb == NULL) { d = &dns_duals[i]; break; }
    }
    if (!d) return -1;
    memset(d, 0, sizeof(*d));
    d->cb = cb;
    d->arg = arg;
    d->name = name;

    /* per-name cache: a family may be known (1), known to have no record
     * (2 - negative cache, no query for it) or unknown (0 - query it) */
    int p4 = dns_cache_probe(name, 0, &d->r4);
    int p6 = dns_cache_probe(name, 1, &d->r6);
    if (p4 == 1) d->st4 = 1;
    else if (p4 == 2) d->st4 = 2;
    if (p6 == 1) d->st6 = 1;
    else if (p6 == 2) d->st6 = 2;
    if (d->st4 && d->st6) {
        /* both families settled from the cache - fire without any query */
        dns_dual_fire(d);
        return (int)(d - dns_duals) | WARPW_DNS_FIRED;
    }
    if (!d->st4 || !d->st6)
        dns_log_name(name);   /* a real resolver query is about to go out */

    if (!d->st4) {
        err_t e4 = dns_gethostbyname_addrtype(name, &d->r4, dns_dual_cb4, d,
                                              LWIP_DNS_ADDRTYPE_IPV4);
        if (e4 == ERR_OK) {
            dns_cache_store(name, &d->r4);  /* answered from the lwIP cache */
            d->st4 = 1;
        } else {
            d->st4 = (e4 == ERR_INPROGRESS) ? 0 : 2;
        }
    }
    if (!d->st6) {
        err_t e6 = dns_gethostbyname_addrtype(name, &d->r6, dns_dual_cb6, d,
                                              LWIP_DNS_ADDRTYPE_IPV6);
        if (e6 == ERR_OK) {
            dns_cache_store(name, &d->r6);  /* answered from the lwIP cache */
            d->st6 = 1;
        } else {
            d->st6 = (e6 == ERR_INPROGRESS) ? 0 : 2;
        }
    }
    if (d->st4 == 0 || d->st6 == 0)
        sys_timeout(WARPW_HE_DNS_MS, dns_dual_grace, d);
    dns_dual_check(d);
    return (int)(d - dns_duals) | (d->fired ? WARPW_DNS_FIRED : 0);
}

void tun_dns_cancel2(int slot)
{
    if (slot < 0 || slot >= 64) return;
    struct dns_dual *d = &dns_duals[slot];
    if (d->cb && !d->fired)
        sys_untimeout(dns_dual_grace, d);
    d->cb = NULL;
    d->cancelled = 1;
}

/* ---------------- tunnel: init / rx / state ---------------- */

int tun_udp_fd(void) { return udp_fd; }

void tun_set_epfd(int epfd) { tun_epfd = epfd; }

int tun_up(void)
{
    ip_addr_t ip;
    u16_t port;
    return wireguardif_peer_is_up(&wg_netif, peer_index, &ip, &port) == ERR_OK;
}

uint32_t tun_rx_ms(void) { return last_rx_ms; }

const char *tun_cur_endpoint(void) { return cur_ep_str; }

void tun_udp_readable(void)
{
    static uint8_t rbuf[2048];
    static uint8_t nbuf[2048];
    for (;;) {
        struct sockaddr_in sa;
        socklen_t sl = sizeof(sa);
        ssize_t n = recvfrom(udp_fd, rbuf, sizeof(rbuf), 0,
                             (struct sockaddr *)&sa, &sl);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) return;
            if (errno == EINTR) continue;
            logf_w(LOG_E, "udp recvfrom: %s", strerror(errno));
            return;
        }
        last_rx_ms = sys_now();
        logf_w(LOG_T, "udp rx %zd bytes from %s:%u", (ssize_t)n,
               inet_ntoa(sa.sin_addr), ntohs(sa.sin_port));

        /* AWG v3: strip the prefix padding, remove the header protection and
         * cut random trailers off handshake messages before parsing.
         * Incoming system packets are labeled in debug, traffic in trace. */
        size_t nlen = 0;
        int type = awg_classify_rx(rbuf, (size_t)n, nbuf, sizeof(nbuf), &nlen);
        if (type < 1) {
            logf_w(LOG_T, "udp rx: junk/unknown packet (%zd bytes)", n);
            continue;
        }
        switch (type) {
            case 2:
                logf_w(LOG_D, "received handshake response from %s:%u",
                       inet_ntoa(sa.sin_addr), ntohs(sa.sin_port));
                break;
            case 3:
                logf_w(LOG_D, "received cookie reply from %s:%u",
                       inet_ntoa(sa.sin_addr), ntohs(sa.sin_port));
                break;
            case 1:
                logf_w(LOG_D, "received handshake initiation (server rekey) from %s:%u",
                       inet_ntoa(sa.sin_addr), ntohs(sa.sin_port));
                break;
            case 4:
                if (nlen == AWG_MSG_TRANSPORT)
                    logf_w(LOG_D, "keepalive received from %s:%u",
                           inet_ntoa(sa.sin_addr), ntohs(sa.sin_port));
                else
                    logf_w(LOG_T, "rx %zu bytes data from %s:%u", nlen,
                           inet_ntoa(sa.sin_addr), ntohs(sa.sin_port));
                break;
            default:
                break;
        }

        struct pbuf *p = pbuf_alloc(PBUF_RAW, (u16_t)nlen, PBUF_RAM);
        if (!p) { logf_w(LOG_D, "rx pbuf alloc fail"); continue; }
        if (pbuf_take(p, nbuf, (u16_t)nlen) != ERR_OK) {
            pbuf_free(p);
            continue;
        }
        ip_addr_t src;
        ip4_addr_t src4;
        ip4_addr_set_u32(&src4, sa.sin_addr.s_addr);
        ip_addr_copy_from_ip4(src, src4);
        wireguardif_network_rx(wg_netif.state, NULL, p, &src, ntohs(sa.sin_port));
    }
}

static int parse_ep(const char *str, char *ip, size_t iplen, uint16_t *port)
{
    char tmp[64];
    size_t sl = strlen(str);
    if (sl >= sizeof(tmp)) return -1;
    memcpy(tmp, str, sl + 1);
    char *colon = strrchr(tmp, ':');
    if (!colon) return -1;
    *colon = 0;
    size_t il = strlen(tmp);
    if (il == 0 || il >= iplen) return -1;
    memcpy(ip, tmp, il + 1);
    int p = atoi(colon + 1);
    if (p <= 0 || p > 65535) return -1;
    *port = (uint16_t)p;
    struct in_addr probe;
    return inet_pton(AF_INET, ip, &probe) == 1 ? 0 : -1;
}

static int udp_socket_create(void)
{
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (x_socket_invalid(fd)) { logf_w(LOG_E, "udp socket: %s", strerror(errno)); return -1; }
    x_nonblock(fd);
    int bsz = 128 * 1024;
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, (const char *)&bsz, sizeof(bsz));
    setsockopt(fd, SOL_SOCKET, SO_SNDBUF, (const char *)&bsz, sizeof(bsz));
    return fd;
}

/* Re-register the UDP socket in the main epoll set (tag 3) */
static void udp_epoll_rebind(int old_fd, int new_fd)
{
    if (tun_epfd < 0) return;
    if (old_fd >= 0) {
        epoll_ctl(tun_epfd, EPOLL_CTL_DEL, old_fd, NULL);
    }
    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN;
    ev.data.u64 = (((uint64_t)new_fd) << 4) | 3;
    epoll_ctl(tun_epfd, EPOLL_CTL_ADD, new_fd, &ev);
}

int tun_switch_endpoint(const char *ip, uint16_t port)
{
    ip_addr_t a;
    ip4_addr_t a4;
    if (inet_pton(AF_INET, ip, &a4.addr) != 1) return -1;
    ip_addr_copy_from_ip4(a, a4);

    logf_w(LOG_I, "switching endpoint %s -> %s:%u", cur_ep_str, ip, port);
    snprintf(cur_ep_ip, sizeof(cur_ep_ip), "%s", ip);
    cur_ep_port = port;
    snprintf(cur_ep_str, sizeof(cur_ep_str), "%s:%u", ip, port);

    /* full WG session reset + new endpoint */
    if (peer_index != WIREGUARDIF_INVALID_INDEX) {
        wireguardif_disconnect(&wg_netif, peer_index);
        wireguardif_update_endpoint(&wg_netif, peer_index, &a, port);
        wireguardif_connect(&wg_netif, peer_index);
    }
    return 0;
}

int tun_reestablish(void)
{
    logf_w(LOG_I, "stability: re-establishing tunnel session (endpoint %s unchanged)",
           cur_ep_str);
    if (peer_index != WIREGUARDIF_INVALID_INDEX)
        wireguardif_disconnect(&wg_netif, peer_index);

    int old_fd = udp_fd;
    int new_fd = udp_socket_create();
    if (new_fd < 0) {
        logf_w(LOG_E, "stability: cannot create new UDP socket, keeping old one");
        new_fd = old_fd;
        old_fd = -1;
    }
    udp_fd = new_fd;
    udp_epoll_rebind(old_fd, new_fd);
    if (old_fd >= 0) close(old_fd);

    if (peer_index != WIREGUARDIF_INVALID_INDEX)
        wireguardif_connect(&wg_netif, peer_index);
    return 0;
}

static int ep_addr_from_cfg(const char *str, char *ip, size_t iplen, uint16_t *port)
{
    return parse_ep(str, ip, iplen, port);
}

int tun_init(struct warpw_cfg *cfg)
{
    g_cfg = *cfg;
    awg_init(cfg);

#ifndef _WIN32
    urandom_fd = open("/dev/urandom", O_RDONLY);
    if (urandom_fd < 0)
        logf_w(LOG_E, "/dev/urandom unavailable - crypto weakened!");
#endif

    ip4_addr_t ipaddr, netmask, gw;
    /* Address from config: "172.16.0.2/32" */
    char addrstr[64];
    snprintf(addrstr, sizeof(addrstr), "%s", cfg->addr);
    char *slash = strchr(addrstr, '/');
    int bits = 32;
    if (slash) { *slash = 0; bits = atoi(slash + 1); }
    if (inet_pton(AF_INET, addrstr, &ipaddr.addr) != 1) {
        logf_w(LOG_E, "bad Address '%s'", cfg->addr);
        return -1;
    }
    /* /32 by default, otherwise mask from the prefix */
    if (bits <= 0 || bits > 32) bits = 32;
    netmask.addr = bits >= 32 ? 0xFFFFFFFFu : htonl(~((1u << (32 - bits)) - 1u) & 0xFFFFFFFFu);
    ip4_addr_set_zero(&gw);

    lwip_init();

    /* DNS servers from config - resolved through the tunnel */
    {
        int idx = 0;
        for (int i = 0; i < cfg->dns_n && idx < DNS_MAX_SERVERS; i++) {
            ip_addr_t d;
            ip4_addr_t d4;
            if (inet_pton(AF_INET, cfg->dns_v4[i], &d4.addr) == 1) {
                ip_addr_copy_from_ip4(d, d4);
                dns_setserver((u8_t)idx++, &d);
            }
        }
#if LWIP_IPV6
        for (int i = 0; i < cfg->dns6_n && idx < DNS_MAX_SERVERS; i++) {
            ip_addr_t d;
            ip6_addr_t d6;
            memset(&d6, 0, sizeof(d6));
            /* inet_pton writes the 16 address bytes in network order, which is
             * exactly the memory layout lwIP expects for ip6_addr_t.addr[] -
             * no byte-order conversion is needed (and any would corrupt it) */
            if (inet_pton(AF_INET6, cfg->dns_v6[i], d6.addr) == 1) {
                ip_addr_copy_from_ip6(d, d6);
                dns_setserver((u8_t)idx++, &d);
            }
        }
#endif
    }

    struct wireguardif_init_data init_data;
    memset(&init_data, 0, sizeof(init_data));
    init_data.private_key = cfg->privkey_b64;
    init_data.listen_port = 51820; /* virtual lwIP pcb port - not used */
    init_data.bind_netif = NULL;

    struct netif *nf = netif_add(&wg_netif, &ipaddr, &netmask, &gw,
                                 &init_data, wireguardif_init, ip_input);
    if (!nf) {
        logf_w(LOG_E, "netif_add(wireguardif) failed");
        return -1;
    }
    nf->mtu = (u16_t)cfg->mtu;
#if LWIP_IPV6
    nf->mtu6 = (u16_t)cfg->mtu;
#endif
    netif_set_up(nf);
    netif_set_default(nf);

#if LWIP_IPV6
    /* Optional IPv6 address inside the tunnel (from Address, IPv6 entry) */
    if (cfg->addr_v6[0]) {
        char v6str[64];
        snprintf(v6str, sizeof(v6str), "%s", cfg->addr_v6);
        char *slash6 = strchr(v6str, '/');
        int bits6 = 128;
        if (slash6) { *slash6 = 0; bits6 = atoi(slash6 + 1); }
        (void)bits6; /* prefix length is informational for a /128 tunnel */
        ip6_addr_t a6;
        memset(&a6, 0, sizeof(a6));
        /* inet_pton writes network-order bytes = lwIP ip6_addr_t memory layout */
        if (inet_pton(AF_INET6, v6str, a6.addr) == 1) {
            s8_t idx6 = -1;
            if (netif_add_ip6_address(nf, &a6, &idx6) == ERR_OK && idx6 >= 0) {
                netif_ip6_addr_set_state(nf, idx6, IP6_ADDR_PREFERRED);
                logf_w(LOG_I, "ipv6 inside tunnel: %s", cfg->addr_v6);
            } else {
                logf_w(LOG_E, "cannot add IPv6 address %s", cfg->addr_v6);
            }
        } else {
            logf_w(LOG_E, "bad IPv6 Address '%s'", cfg->addr_v6);
        }
    }
#endif

    struct wireguardif_peer peer;
    wireguardif_peer_init(&peer);
    peer.public_key = cfg->pubkey_b64;
    /* PresharedKey from the config (raw bytes, decoded at startup) */
    static uint8_t psk_bytes[32];
    peer.preshared_key = NULL;
    if (cfg->psk_set) {
        memcpy(psk_bytes, cfg->psk, sizeof(psk_bytes));
        peer.preshared_key = psk_bytes;
    }
    ip4_addr_set_any(ip_2_ip4(&peer.allowed_ip));
    ip4_addr_set_zero(ip_2_ip4(&peer.allowed_mask)); /* 0.0.0.0/0 */
    uint16_t eport = 51820;
    if (ep_addr_from_cfg(cfg->endpoint, cur_ep_ip, sizeof(cur_ep_ip), &eport)) {
        logf_w(LOG_E, "bad Endpoint '%s'", cfg->endpoint);
        return -1;
    }
    cur_ep_port = eport;
    snprintf(cur_ep_str, sizeof(cur_ep_str), "%s:%u", cur_ep_ip, cur_ep_port);
    ip4_addr_t ep4;
    inet_pton(AF_INET, cur_ep_ip, &ep4.addr);
    ip_addr_copy_from_ip4(peer.endpoint_ip, ep4);
    peer.endport_port = eport;
    peer.keep_alive = (u16_t)cfg->keepalive;

    if (wireguardif_add_peer(nf, &peer, &peer_index) != ERR_OK ||
        peer_index == WIREGUARDIF_INVALID_INDEX) {
        logf_w(LOG_E, "wireguardif_add_peer failed");
        return -1;
    }
#if LWIP_IPV6
    /* ::/0 in the second allowed-ip slot: inbound IPv6 packets from the peer
     * (SYN-ACK etc.) are filtered against this list - without it all v6
     * traffic would be dropped */
    {
        ip_addr_t any6, mask6;
        ip_addr_set_any(1, &any6);
        ip_addr_set_any(1, &mask6);
        if (wireguardif_peer_add_allowed_ip(nf, peer_index, &any6, &mask6) != ERR_OK)
            logf_w(LOG_E, "cannot add ::/0 allowed ip (inbound v6 stays filtered)");
    }
#endif
    if (wireguardif_connect(nf, peer_index) != ERR_OK) {
        logf_w(LOG_E, "wireguardif_connect failed");
        return -1;
    }
    logf_w(LOG_I, "tunnel init ok: %s%s%s, mtu=%d, endpoint=%s, keepalive=%d",
           addrstr,
           cfg->addr_v6[0] ? " + " : "", cfg->addr_v6[0] ? cfg->addr_v6 : "",
           cfg->mtu, cur_ep_str, cfg->keepalive);

    {
        /* one-line summary of the applied obfuscation parameters */
        char s[128], hs[128];
        snprintf(s, sizeof(s), "%d,%d,%d,%d",
                 cfg->s_pad[0], cfg->s_pad[1], cfg->s_pad[2], cfg->s_pad[3]);
        size_t off = 0;
        hs[0] = 0;
        for (int i = 0; i < 4; i++) {
            if (cfg->h[i].lo == cfg->h[i].hi)
                off += (size_t)snprintf(hs + off, sizeof(hs) - off, "%s%u", i ? "," : "", cfg->h[i].lo);
            else
                off += (size_t)snprintf(hs + off, sizeof(hs) - off, "%s%u-%u", i ? "," : "",
                                        cfg->h[i].lo, cfg->h[i].hi);
        }
        logf_w(LOG_I, "awg params: s1..s4=[%s], h1..h4=[%s], hpk=%s, psk=%s, rekey=%us, reject=%us",
               s, hs, cfg->hpk_set ? "on" : "off", cfg->psk_set ? "set" : "none",
               (unsigned)warpw_rekey_after_time, (unsigned)warpw_reject_after_time);
    }

    /* OS UDP socket for WG traffic */
    udp_fd = udp_socket_create();
    if (udp_fd < 0) return -1;
    return 0;
}
