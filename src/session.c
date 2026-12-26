/* Session pool: SOCKS4/4a/5 and HTTP <-> lwIP pcb. Rules (stability first):
 *  - static pool of sessions; the only dynamic allocation is the tunnel->
 *    client staging buffer (TCP_WND bytes, lazily malloc'd per active
 *    session, freed in sess_destroy);
 *  - symmetric shutdown (client_fd <-> pcb, flags tun_fin/cli_fin/closing);
 *  - tunnel->client data: lwIP delivers pbuf chains into a per-session
 *    queue (pbuf_cat); a chain is consumed only when the staging buffer
 *    has room, and tcp_recved() is credited exactly then - while the
 *    client is slow the advertised window stays closed, so the queue is
 *    bounded by one window; every pbuf is freed exactly once (on
 *    consumption, on session destroy, or by the early-return guards in
 *    pcb_recv);
 *  - backpressure: tcp_sndbuf < 2*MSS -> EPOLLIN removed, resume in tcp_sent;
 *  - tcp_poll + last_activity: kill half-stuck sessions;
 *  - pending_ack: bytes queued to the pcb but not sent/acked - used by the
 *    channel stability mode (-r) to detect a stalled tunnel. */
#include "session.h"
#include "tunnel.h"
#include "fallback.h"
#include "config.h"
#include "log.h"
#include "oscompat.h"

#ifndef _WIN32
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#endif

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "lwip/tcp.h"
#include "lwip/pbuf.h"
#include "lwip/ip_addr.h"
#include "lwip/ip4.h"
#include "lwip/ip6.h"
#include "lwip/ip6_addr.h"

static struct session g_sessions[WARPW_MAX_SESSIONS];
static int g_epfd = -1;
static int g_lfd_socks = -1;
static int g_lfd_http = -1;

int g_af_mode = WARPW_AF_HE; /* -4/-6/-46/-64 override; default = Happy Eyeballs */

static err_t pcb_connected(void *arg, struct tcp_pcb *tpcb, err_t err);
static void proto_fail_reply(struct session *s, int code);
static int target_failover(struct session *s);
static void target_resolve_cb(const char *name, void *ipaddr_void, void *arg);

static uint32_t now_ms(void)
{
    extern u32_t sys_now(void);
    return sys_now();
}

/* ---------------- small helpers ---------------- */

static const char *ip4_to_str(const uint8_t *ip, char *buf, size_t blen)
{
    snprintf(buf, blen, "%u.%u.%u.%u", ip[0], ip[1], ip[2], ip[3]);
    return buf;
}

static const char *ip6_to_str(const uint8_t *ip6, char *buf, size_t blen)
{
    if (!inet_ntop(AF_INET6, ip6, buf, (socklen_t)blen))
        snprintf(buf, blen, "(bad-ipv6)");
    return buf;
}

/* ---------------- epoll bookkeeping ---------------- */

static int sess_can_read(const struct session *s)
{
    return !s->cli_fin && !s->backpressure &&
           (s->state == SS_PROTO_HDR || s->state == SS_TUNNEL);
}

static void sess_update_epoll(struct session *s)
{
    struct epoll_event ev;
    uint32_t e = 0;
    if (s->fd < 0) return;
    if (sess_can_read(s)) e |= EPOLLIN;
    if (s->out_len > s->out_off || s->rx_head) e |= EPOLLOUT;
    memset(&ev, 0, sizeof(ev));
    ev.events = e;
    ev.data.u64 = (((uint64_t)s->fd) << 4) | 4;
    epoll_ctl(g_epfd, EPOLL_CTL_MOD, s->fd, &ev);
}

/* ---------------- destroy ---------------- */

/* detach callbacks and abort a pcb without firing tcp_err */
static void pcb_detach_abort(struct tcp_pcb *pcb)
{
    tcp_arg(pcb, NULL);
    tcp_recv(pcb, NULL);
    tcp_sent(pcb, NULL);
    tcp_err(pcb, NULL);
    tcp_poll(pcb, NULL, 0);
    tcp_abort(pcb); /* RST through the tunnel; pcb freed immediately */
}

static void sess_destroy(struct session *s)
{
    if (!s->used || s->closing) return;
    s->closing = 1;

    if (s->dns_slot >= 0) {
        tun_dns_cancel(s->dns_slot);
        s->dns_slot = -1;
    }
    if (s->dns_slot2 >= 0) {
        tun_dns_cancel2(s->dns_slot2);
        s->dns_slot2 = -1;
    }
    if (s->fd >= 0) {
        epoll_ctl(g_epfd, EPOLL_CTL_DEL, s->fd, NULL);
        close(s->fd);
        s->fd = -1;
    }
    if (s->pcb) {
        pcb_detach_abort((struct tcp_pcb *)s->pcb);
        s->pcb = NULL;
    }
    if (s->pcb2) {
        pcb_detach_abort((struct tcp_pcb *)s->pcb2);
        s->pcb2 = NULL;
    }
    if (s->rx_head) {
        /* free everything still queued from lwIP - pbuf_free follows ->next
         * and releases the whole remaining chain (no leak on any exit path) */
        pbuf_free(s->rx_head);
        s->rx_head = s->rx_tail = NULL;
        s->rx_bytes = 0;
    }
    free(s->outbuf);
    s->outbuf = NULL;
    memset(s, 0, sizeof(*s));
}

/* Graceful finish: both sides at FIN, buffers empty */
static void sess_try_finish(struct session *s)
{
    if (!s->used || s->closing) return;
    if (s->tun_fin && s->cli_fin && s->out_len == 0 && !s->rx_head) {
        struct tcp_pcb *pcb = (struct tcp_pcb *)s->pcb;
        if (pcb) {
            tcp_arg(pcb, NULL);
            tcp_recv(pcb, NULL);
            tcp_sent(pcb, NULL);
            tcp_err(pcb, NULL);
            tcp_poll(pcb, NULL, 0);
            tcp_close(pcb);
            s->pcb = NULL;
        }
        sess_destroy(s);
    }
}

static void sess_kill(struct session *s, const char *why, int tunnel_fail)
{
    if (!s->used || s->closing) return;
    /* kept for the log signature; session/site kills do NOT feed the endpoint
     * fallback counter - server health is tracked via WG handshake liveness.
     * Per-session kills are routine events - debug level (the endpoint switch
     * itself and tunnel failures are logged at info instead). */
    (void)tunnel_fail;
    logf_w(LOG_D, "kill fd=%d %s -> %s:%u (%s)",
           s->fd, s->peer, s->host, s->port, why);
    sess_destroy(s);
}

/* ---------------- outbuf flush ---------------- */

/* Move the queued pbuf chain into the staging buffer. The pcb window is
 * credited (tcp_recved) exactly for bytes that leave lwIP, so while the
 * client socket is slow the advertised window stays closed and the queue
 * never grows beyond one window (<= TCP_WND, and pbuf tot_len is 16-bit).
 * When the staging buffer has room for the whole queue, it is consumed in
 * ONE shot: copy, free the whole chain, credit. Partial consumption is
 * deliberately avoided - pbuf_cat maintains tot_len only on the chain
 * head, so eating leading pbufs would leave the bookkeeping inconsistent. */
static void sess_rx_drain(struct session *s)
{
    if (!s->rx_head) return;
    if (!s->outbuf) {
        s->outbuf = malloc(TCP_WND);
        if (!s->outbuf) {
            logf_w(LOG_E, "no memory for staging buffer fd=%d", s->fd);
            sess_kill(s, "no memory", 0);
            return;
        }
    }
    struct tcp_pcb *pcb = (struct tcp_pcb *)s->pcb;
    if (s->rx_head->tot_len > 0 &&
        s->out_len + s->rx_head->tot_len <= (size_t)TCP_WND) {
        struct pbuf *ch = s->rx_head;   /* head tot_len = whole queue */
        u16_t n = ch->tot_len;
        u16_t copied = pbuf_copy_partial(ch, s->outbuf + s->out_len, n, 0);
        if (copied != n) {
            /* cannot happen - n is the chain tot_len; kill before touching
             * the queue so sess_destroy frees everything untouched */
            logf_w(LOG_E, "pbuf copy short fd=%d (%u/%u)", s->fd, copied, n);
            sess_kill(s, "pbuf copy short", 0);
            return;
        }
        s->out_len += copied;
        s->rx_head = s->rx_tail = NULL;
        s->rx_bytes -= n;
        pbuf_free(ch);          /* ->next intact: frees the whole chain */
        if (pcb)
            tcp_recved(pcb, n);
    }
    if (s->rx_head && s->rx_head->tot_len == 0) {
        /* unreachable with real lwIP traffic - anti-spin guard */
        pbuf_free(s->rx_head);
        s->rx_head = s->rx_tail = NULL;
        s->rx_bytes = 0;
    }
}

static void sess_flush_out(struct session *s)
{
    for (;;) {
        while (s->used && !s->closing && s->out_len > s->out_off && s->fd >= 0) {
            ssize_t n = x_write(s->fd, s->outbuf + s->out_off, s->out_len - s->out_off);
            if (n > 0) {
                s->out_off += (size_t)n;
                continue;
            }
            if (n < 0 && errno == EINTR) continue;
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                sess_update_epoll(s); /* enables EPOLLOUT */
                return;
            }
            sess_kill(s, "client write error", 0);
            return;
        }
        if (!s->used || s->closing) return;
        s->out_off = s->out_len = 0;
        sess_rx_drain(s);       /* refill from the pbuf queue */
        if (!s->used || s->closing) return; /* killed inside (no memory) */
        if (s->out_len == 0) break;         /* queue empty - nothing to write */
    }
    if (s->tun_fin && !s->rx_head && s->fd >= 0 && !s->cli_fin)
        shutdown(s->fd, SHUT_WR); /* relay server FIN to the client */
    sess_update_epoll(s);
    sess_try_finish(s);
}

/* ---------------- lwIP pcb callbacks ---------------- */

static err_t pcb_recv(void *arg, struct tcp_pcb *tpcb, struct pbuf *p, err_t err)
{
    struct session *s = ((struct tgt_attempt *)arg)->s;
    if (!s || s->closing) { if (p) pbuf_free(p); return ERR_OK; }

    if (p == NULL) {
        /* server closed the stream (FIN) - relayed once everything drains */
        s->tun_fin = 1;
        tcp_recv(tpcb, NULL);
        if (!s->rx_head && s->out_len == s->out_off && s->fd >= 0 && !s->cli_fin)
            shutdown(s->fd, SHUT_WR);
        sess_update_epoll(s);
        sess_try_finish(s);
        return ERR_OK;
    }
    if (err != ERR_OK) {
        pbuf_free(p);
        return ERR_OK;
    }
    if (s->state != SS_TUNNEL) { pbuf_free(p); return ERR_OK; }

    /* queue the chain; lwIP's own receive window bounds the queue - the
     * window is only credited (tcp_recved in sess_rx_drain) when data
     * actually moves towards the client socket */
    s->rx_bytes += p->tot_len;
    if (s->rx_head)
        pbuf_cat(s->rx_head, p);    /* appends the chain, updates head tot_len */
    else
        s->rx_head = p;
    s->rx_tail = p;
    s->last_activity = now_ms();
    sess_flush_out(s);
    return ERR_OK;
}

static err_t pcb_sent(void *arg, struct tcp_pcb *tpcb, u16_t len)
{
    struct session *s = ((struct tgt_attempt *)arg)->s;
    (void)tpcb;
    if (!s || s->closing) return ERR_OK;
    if (len >= s->pending_ack) s->pending_ack = 0;
    else s->pending_ack -= len;
    s->last_activity = now_ms();
    if (s->backpressure && !s->cli_fin && s->state == SS_TUNNEL) {
        s->backpressure = 0;
        sess_update_epoll(s);
    }
    return ERR_OK;
}

static void pcb_err(void *arg, err_t err)
{
    struct tgt_attempt *at = (struct tgt_attempt *)arg;
    struct session *s = at ? at->s : NULL;
    if (!s || s->closing) return;
    /* lwIP already destroyed the pcb */
    if (at->role == 2) {
        s->pcb2 = NULL;
        /* HE: the parallel second-family attempt has already been tried -
         * do not start it a second time when the primary attempt dies later */
        if (g_af_mode == WARPW_AF_HE)
            s->af_fell_back = 1;
    } else {
        s->pcb = NULL;
    }
    if (s->attempts > 0) s->attempts--;

    /* pcb errors are target-side events (site refused, retransmissions
     * exhausted); they are NOT counted for the endpoint fallback - the
     * server health is tracked by the WG handshake liveness instead */
    if (s->state == SS_CONNECTING) {
        if (s->attempts > 0)
            return; /* the other attempt is still alive - wait for it */
        if (target_failover(s))
            return; /* next family is being tried */
        sess_kill(s, err == ERR_RST ? "target refused" : "connect failed", 0);
    } else if (s->state == SS_TUNNEL) {
        sess_kill(s, err == ERR_RST ? "target reset" : "tunnel reset", 0);
    } else {
        sess_destroy(s);
    }
}

static err_t pcb_poll(void *arg, struct tcp_pcb *tpcb)
{
    struct session *s = ((struct tgt_attempt *)arg)->s;
    (void)tpcb;
    if (!s || s->closing) return ERR_OK;
    uint32_t now = now_ms();
    if (now - s->last_activity > WARPW_IDLE_MS) {
        sess_kill(s, "idle timeout", 0);
        return ERR_ABRT;
    }
    return ERR_OK;
}

/* ---------------- target connect ---------------- */

/* Start one connection attempt to the stored address. role: 1 = primary pcb,
 * 2 = secondary (Happy Eyeballs race). 0 = ok, -1 = attempt not started. */
static int target_tcp_connect(struct session *s, int use_v6, int role)
{
    struct tgt_attempt *at = (role == 2) ? &s->at2 : &s->at1;
    at->s = s;
    at->role = role;
    at->fam = use_v6 ? 6 : 4;

    ip_addr_t dst;
    memset(&dst, 0, sizeof(dst));
    if (use_v6) {
        /* s->dst6 holds the address bytes in network order, which is exactly
         * the memory layout lwIP uses for ip6_addr_t.addr[] - plain copy,
         * any htonl/ntohl here would corrupt every word of the address */
        ip6_addr_t a6;
        memset(&a6, 0, sizeof(a6));
        memcpy(a6.addr, s->dst6, 16);
        ip_addr_copy_from_ip6(dst, a6);
    } else {
        memcpy(&ip_2_ip4(&dst)->addr, s->dst_ip, 4);
    }

    if (role == 1)
        s->af_primary = use_v6 ? 6 : 4;

    struct tcp_pcb *pcb = tcp_new_ip_type(IPADDR_TYPE_ANY); /* dual-stack */
    if (!pcb) {
        if (role == 2) return -1;
        proto_fail_reply(s, 1);
        sess_kill(s, "tcp_new failed", 0);
        return -1;
    }
    tcp_arg(pcb, at);
    tcp_recv(pcb, pcb_recv);
    tcp_sent(pcb, pcb_sent);
    tcp_err(pcb, pcb_err);
    tcp_poll(pcb, pcb_poll, 16); /* every 8 s */

    err_t err = tcp_connect(pcb, &dst, s->port, pcb_connected);
    if (err != ERR_OK) {
        /* instant failure (ERR_RTE: the family has no route inside the
         * tunnel) - move on to the other family right away */
        int fb_ok = role == 1 && !s->have_dst_ip && !s->af_fell_back &&
                   ((g_af_mode == WARPW_AF_HE &&
                     (use_v6 ? s->have_dst4 : s->have_dst6)) ||
                    (g_af_mode == WARPW_AF_46 && !use_v6) ||
                    (g_af_mode == WARPW_AF_64 && use_v6));
        pcb_detach_abort(pcb);
        if (fb_ok && target_failover(s))
            return 0;
        if (role == 2) return -1;
        proto_fail_reply(s, err == ERR_RTE ? 0x05 : 0x01); /* 0x05 = net unreachable */
        sess_kill(s, "tcp_connect failed", 0);
        return -1;
    }
    if (role == 1) {
        s->pcb = pcb;
        s->attempts = 1;
        s->state = SS_CONNECTING;
        s->wait_since = now_ms();
    } else {
        s->pcb2 = pcb;
        s->attempts++;
        s->wait_since = now_ms(); /* fresh window for the race */
    }
    logf_w(LOG_D, "connect attempt fd=%d -> %s:%u v%d (attempt %d)",
           s->fd, s->host, s->port, at->fam, role);
    return 0;
}

/* Strict modes: the preferred family failed (resolve/connect error/timeout) -
 * try the other one. Happy Eyeballs: the preferred v6 attempt died before the
 * race even started - move to v4 at once. Returns 1 when a next attempt was
 * started, 0 when the session is done. */
static int target_failover(struct session *s)
{
    int mode = g_af_mode;
    if (s->have_dst_ip || s->af_fell_back)
        return 0; /* explicit literal target, or the other family was tried */

    int want_v6;
    if (mode == WARPW_AF_46) {
        if (s->af_primary != 4) return 0;
        want_v6 = 1;
    } else if (mode == WARPW_AF_64) {
        if (s->af_primary != 6) return 0;
        want_v6 = 0;
    } else if (mode == WARPW_AF_HE) {
        /* the primary attempt died before the race started - try the other
         * family right away (either direction: the recorded cache order
         * may prefer IPv4) */
        if (s->af_primary == 6 && !s->have_dst4) return 0;
        if (s->af_primary == 4 && !s->have_dst6) return 0;
        logf_w(LOG_I, "happy eyeballs: IPv%d unreachable, switching to IPv%d fd=%d",
               s->af_primary, s->af_primary == 6 ? 4 : 6, s->fd);
        s->af_fell_back = 1;
        return target_tcp_connect(s, s->af_primary == 4, 1) == 0 ? 1 : 0;
    } else {
        return 0; /* -ipv 4 / -ipv 6: no fallback */
    }

    s->af_fell_back = 1;
    logf_w(LOG_I, "%s: %s failed, falling back to %s fd=%d",
           mode == WARPW_AF_46 ? "af 46" : "af 64",
           mode == WARPW_AF_46 ? "IPv4" : "IPv6",
           mode == WARPW_AF_46 ? "IPv6" : "IPv4", s->fd);
    int r = tun_resolve_family(s->host, want_v6, target_resolve_cb, s);
    if (r < 0)
        return 0;
    if (!(r & WARPW_DNS_FIRED)) {
        /* pending resolve: cancelable slot + fresh RESOLVING window;
         * a synchronous (cache) fire already owns the state */
        s->dns_slot = r;
        s->state = SS_RESOLVING;
        s->wait_since = now_ms();
    }
    return 1;
}

static void target_resolve_cb(const char *name, void *ipaddr_void, void *arg)
{
    struct session *s = (struct session *)arg;
    (void)name;
    if (!s->used || s->closing) return;
    s->dns_slot = -1;
    const ip_addr_t *ip = (const ip_addr_t *)ipaddr_void;
    if (!ip || ip_addr_isany(ip)) {
        /* DNS failures are client-side problems (config, resolver, network)
         * and are NOT counted for the endpoint fallback */
        if (target_failover(s))
            return;
        proto_fail_reply(s, 1);
        sess_kill(s, "dns resolve failed", 0);
        return;
    }
    if (IP_IS_V6(ip)) {
        const ip6_addr_t *a6 = ip_2_ip6(ip);
        /* lwIP ip6_addr_t memory is the address in network byte order;
         * s->dst6 keeps the same layout (used for logging and connects) */
        memcpy(s->dst6, a6->addr, 16);
        s->dst_is_v6 = 1;
    } else {
        memcpy(s->dst_ip, &ip_2_ip4(ip)->addr, 4);
        s->dst_is_v6 = 0;
    }
    target_tcp_connect(s, s->dst_is_v6, 1);
}

/* Happy Eyeballs: both families resolved - race them. The try-order comes
 * from the DNS cache (the family that won the last connect race; IPv6
 * first until a winner is recorded). */
static void target_resolve2_cb(const char *name, const void *v4, const void *v6, void *arg)
{
    struct session *s = (struct session *)arg;
    (void)name;
    if (!s->used || s->closing) return;
    s->dns_slot2 = -1;
    if (v4) {
        memcpy(s->dst_ip, &ip_2_ip4((const ip_addr_t *)v4)->addr, 4);
        s->have_dst4 = 1;
    }
    if (v6) {
        memcpy(s->dst6, ip_2_ip6((const ip_addr_t *)v6)->addr, 16);
        s->have_dst6 = 1;
    }
    if (!s->have_dst4 && !s->have_dst6) {
        proto_fail_reply(s, 1);
        sess_kill(s, "dns resolve failed", 0);
        return;
    }
    int pref6 = !s->have_dst4 || (s->have_dst6 && tun_dns_order(s->host) != 4);
    if (pref6) {
        s->dst_is_v6 = 1;
        if (s->have_dst4)
            s->hb_deadline = now_ms() + WARPW_HE_DELAY_MS;
        target_tcp_connect(s, 1, 1);
        return;
    }
    s->dst_is_v6 = 0;
    if (s->have_dst6)
        s->hb_deadline = now_ms() + WARPW_HE_DELAY_MS;
    target_tcp_connect(s, 0, 1);
}

static int target_start(struct session *s)
{
    if (s->have_dst_ip)
        return target_tcp_connect(s, s->dst_is_v6, 1);

    int mode = g_af_mode;
    if (mode == WARPW_AF_HE) {
        int r = tun_resolve2(s->host, target_resolve2_cb, s);
        if (r < 0) {
            proto_fail_reply(s, 1);
            sess_kill(s, "resolve slot exhausted", 0);
            return -1;
        }
        if (!(r & WARPW_DNS_FIRED) && !s->closing) {
            /* pending resolve: cancelable slot + RESOLVING window. A
             * synchronous (cache) fire already started the connect or
             * killed the session - do not rewind the state (it used to
             * strand the 250 ms second-family attempt on cache hits). */
            s->dns_slot2 = r;
            s->state = SS_RESOLVING;
            s->wait_since = now_ms();
        }
        return 0;
    }
    int want_v6 = (mode == WARPW_AF_6 || mode == WARPW_AF_64);
    int r = tun_resolve_family(s->host, want_v6, target_resolve_cb, s);
    if (r < 0) {
        proto_fail_reply(s, 1);
        sess_kill(s, "resolve slot exhausted", 0);
        return -1;
    }
    if (!(r & WARPW_DNS_FIRED) && !s->closing) {
        s->dns_slot = r;
        s->state = SS_RESOLVING;
        s->wait_since = now_ms();
    }
    return 0;
}

/* ---------------- protocol replies ---------------- */

static void proto_success_reply(struct session *s)
{
    if (s->proto == SP_SOCKS5) {
        if (s->socks_ver == 4) {
            static const uint8_t rep[8] = { 0x00, 0x5A, 0, 0, 0, 0, 0, 0 };
            (void)!x_write(s->fd, rep, sizeof(rep));
        } else {
            uint8_t rep[10] = { 0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0 };
            (void)!x_write(s->fd, rep, sizeof(rep));
        }
    } else {
        static const char ok200[] = "HTTP/1.1 200 Connection established\r\n\r\n";
        (void)!x_write(s->fd, ok200, sizeof(ok200) - 1);
    }
}

void proto_fail_reply(struct session *s, int code)
{
    if (s->fd < 0) return;
    if (s->proto == SP_SOCKS5) {
        if (s->socks_ver == 4) {
            uint8_t rep[8] = { 0x00, 0x5B, 0, 0, 0, 0, 0, 0 };
            (void)!x_write(s->fd, rep, sizeof(rep));
        } else {
            uint8_t rep[10] = { 0x05, (uint8_t)(code & 0xff), 0x00, 0x01, 0, 0, 0, 0, 0, 0 };
            (void)!x_write(s->fd, rep, sizeof(rep));
        }
    } else {
        static const char bad502[] = "HTTP/1.1 502 Bad Gateway\r\n\r\n";
        (void)!x_write(s->fd, bad502, sizeof(bad502) - 1);
    }
}

/* ---------------- SOCKS4 / SOCKS4a ----------------
 * Request: VER CMD DSTPORT(2) DSTIP(4) USERID... NUL
 * 4a: DSTIP = 0.0.0.x (x != 0), hostname follows USERID NUL, terminated by NUL.
 * Reply: VN=0, CD (0x5A granted / 0x5B failed), port(2), ip(4). */

/* returns 0 = dispatched, 1 = need more data, -1 = error (handled) */
static int socks4_request(struct session *s)
{
    uint8_t *req = s->req;
    uint16_t port;
    int is4a = 0;

    if (s->req_len < 9) return 1; /* 8 fixed bytes + at least USERID NUL */
    if (req[1] != 0x01) {         /* CONNECT only */
        proto_fail_reply(s, 0x5B);
        sess_kill(s, "socks4 cmd unsupported", 0);
        return -1;
    }
    port = ((uint16_t)req[2] << 8) | req[3];

    if (req[4] == 0 && req[5] == 0 && req[6] == 0 && req[7] != 0) {
        /* SOCKS4a: hostname after USERID NUL */
        const uint8_t *p = req + 8;
        const uint8_t *end = req + s->req_len;
        const uint8_t *hn = NULL;
        while (p < end) {
            if (*p == 0) { hn = p + 1; break; }
            p++;
        }
        if (!hn) {
            if (s->req_len >= sizeof(s->req)) {
                proto_fail_reply(s, 0x5B);
                sess_kill(s, "socks4 request too large", 0);
                return -1;
            }
            return 1; /* USERID terminator not seen yet */
        }
        const uint8_t *q = hn;
        while (q < end && *q) q++;
        if (q == end) {
            if (s->req_len >= sizeof(s->req)) {
                proto_fail_reply(s, 0x5B);
                sess_kill(s, "socks4 request too large", 0);
                return -1;
            }
            return 1; /* hostname terminator not seen yet */
        }
        size_t dl = (size_t)(q - hn);
        if (dl >= sizeof(s->host)) {
            proto_fail_reply(s, 0x5B);
            sess_kill(s, "socks4 hostname too long", 0);
            return -1;
        }
        memcpy(s->host, hn, dl);
        s->host[dl] = 0;
        is4a = 1;
    }

    if (!is4a) {
        char b[16];
        ip4_to_str(req + 4, b, sizeof(b));
        snprintf(s->host, sizeof(s->host), "%s", b);
        memcpy(s->dst_ip, req + 4, 4);
        s->dst_is_v6 = 0;
        s->have_dst_ip = 1;
    }
    s->port = port;
    s->req_len = 0;

    logf_w(LOG_D, "socks4%c connect fd=%d -> %s:%u",
           is4a ? 'a' : ' ', s->fd, s->host, s->port);

    if (!tun_up()) {
        s->state = SS_WAIT_TUNNEL;
        s->wait_since = now_ms();
        return 0;
    }
    target_start(s);
    return 0;
}

/* ---------------- SOCKS5 ---------------- */

static void socks_dispatch(struct session *s)
{
    /* req: 05 cmd 00 atyp [addr] port */
    uint8_t cmd = s->req[1];
    uint8_t atyp = s->req[3];
    size_t need;
    uint16_t port = 0;

    if (cmd != 0x01) {
        proto_fail_reply(s, 0x07); /* command not supported */
        sess_kill(s, "socks cmd unsupported", 0);
        return;
    }
    switch (atyp) {
        case 0x01:
            need = 4 + 4 + 2;
            if (s->req_len < need) return; /* wait */
            memcpy(s->dst_ip, s->req + 4, 4);
            s->dst_is_v6 = 0;
            s->have_dst_ip = 1;
            {
                char b[16];
                snprintf(s->host, sizeof(s->host), "%s",
                         ip4_to_str(s->dst_ip, b, sizeof(b)));
            }
            port = ((uint16_t)s->req[8] << 8) | s->req[9];
            break;
        case 0x03: {
            uint8_t dl = s->req[4];
            need = (size_t)(5 + dl + 2);
            if (s->req_len < need) return;
            memcpy(s->host, s->req + 5, dl);
            s->host[dl] = 0;
            port = ((uint16_t)s->req[5 + dl] << 8) | s->req[6 + dl];
            break;
        }
        case 0x04:
            need = 4 + 16 + 2;
            if (s->req_len < need) return;
            memcpy(s->dst6, s->req + 4, 16);
            s->dst_is_v6 = 1;
            s->have_dst_ip = 1;
            {
                char b[64];
                snprintf(s->host, sizeof(s->host), "%s",
                         ip6_to_str(s->dst6, b, sizeof(b)));
            }
            port = ((uint16_t)s->req[20] << 8) | s->req[21];
            break;
        default:
            proto_fail_reply(s, 0x08); /* atyp unsupported */
            sess_kill(s, "socks atyp unsupported", 0);
            return;
    }
    s->port = port;
    s->req_len = 0;

    if (!tun_up()) {
        s->state = SS_WAIT_TUNNEL;
        s->wait_since = now_ms();
        return;
    }
    target_start(s);
}

static void socks_greeting(struct session *s)
{
    uint8_t nmethods = s->req[1];
    if (s->req_len < (size_t)(2 + nmethods)) return;
    int have_noauth = 0;
    for (size_t i = 2; i < (size_t)2 + nmethods; i++)
        if (s->req[i] == 0x00) have_noauth = 1;
    const uint8_t rep[2] = { 0x05, have_noauth ? 0x00 : 0xFF };
    (void)!x_write(s->fd, rep, 2);
    if (!have_noauth) {
        sess_kill(s, "socks: no acceptable auth", 0);
        return;
    }
    s->socks_ver = 5;
    s->phase = 2;
    s->req_len = 0;
}

static void socks_data(struct session *s)
{
    if (s->req_len < 1) return;
    if (s->phase == 1) {
        if (s->req[0] == 0x05) {
            if (s->req_len < 2) return;
            socks_greeting(s);
        } else if (s->req[0] == 0x04) {
            s->socks_ver = 4;
            socks4_request(s);
        } else {
            sess_kill(s, "socks: bad version", 0);
        }
    } else {
        if (s->req_len < 6) return;
        if (s->req[0] != 0x05) {
            sess_kill(s, "socks: bad version", 0);
            return;
        }
        socks_dispatch(s);
    }
}

/* ---------------- HTTP ---------------- */

static void http_data(struct session *s)
{
    /* look for end of head */
    static const char crlfcrlf[] = "\r\n\r\n";
    if (s->req_len < 16) return;
    uint8_t *end = NULL;
    for (size_t i = 0; i + 4 <= s->req_len; i++) {
        if (!memcmp(s->req + i, crlfcrlf, 4)) { end = s->req + i; break; }
    }
    if (!end) {
        if (s->req_len >= sizeof(s->req)) {
            sess_kill(s, "http head too large", 0);
        }
        return;
    }
    size_t head_len = (size_t)(end - s->req) + 4;
    size_t tail_len = s->req_len - head_len; /* body arrived with the head */

    char method[16], target[512], ver[16];
    if (sscanf((char *)s->req, "%15s %511s %15s", method, target, ver) != 3) {
        sess_kill(s, "http: bad request line", 0);
        return;
    }
    if (!strcmp(method, "CONNECT")) {
        char hb[200]; int hp;
        if (target[0] == '[') {
            if (cfg_parse_bind6(target, hb, sizeof(hb), &hp) || hp <= 0) {
                proto_fail_reply(s, 0);
                sess_kill(s, "http: bad CONNECT target", 0);
                return;
            }
            snprintf(s->host, sizeof(s->host), "%s", hb);
            s->dst_is_v6 = 1;
            s->have_dst_ip = 1;
            if (inet_pton(AF_INET6, hb, s->dst6) != 1) {
                s->dst_is_v6 = 0;
                s->have_dst_ip = 0;
            }
        } else if (cfg_parse_bind(target, hb, sizeof(hb), &hp) == 0 && hp > 0) {
            snprintf(s->host, sizeof(s->host), "%s", hb);
            s->dst_is_v6 = 0;
            s->have_dst_ip = 0; /* may be a hostname or a v4 literal */
            {
                struct in_addr probe;
                if (inet_pton(AF_INET, hb, &probe) == 1) {
                    memcpy(s->dst_ip, &probe.s_addr, 4);
                    s->dst_is_v6 = 0;
                    s->have_dst_ip = 1;
                }
            }
        } else {
            proto_fail_reply(s, 0);
            sess_kill(s, "http: bad CONNECT target", 0);
            return;
        }
        s->port = (uint16_t)hp;
        s->req_len = 0;
        if (!tun_up()) { s->state = SS_WAIT_TUNNEL; s->wait_since = now_ms(); return; }
        target_start(s);
        return;
    }

    /* absolute URI: method http://host[:port]/path HTTP/1.x */
    if (strncmp(target, "http://", 7)) {
        proto_fail_reply(s, 0);
        sess_kill(s, "http: not absolute URI", 0);
        return;
    }
    char hostport[260], path[512];
    const char *ps = target + 7;
    const char *sl = strchr(ps, '/');
    if (!sl) { proto_fail_reply(s, 0); sess_kill(s, "http: no path", 0); return; }
    size_t hl = (size_t)(sl - ps);
    if (hl >= sizeof(hostport)) { sess_kill(s, "http host too long", 0); return; }
    memcpy(hostport, ps, hl);
    hostport[hl] = 0;
    snprintf(path, sizeof(path), "%s", sl);

    int hp = 80;
    if (hostport[0] == '[') {
        char hb[200];
        /* "[v6]:port" or bare "[v6]" (port defaults to 80) */
        const char *cb = strrchr(hostport, ']');
        if (!cb || (cb[1] != '\0' && cb[1] != ':')) {
            proto_fail_reply(s, 0);
            sess_kill(s, "http: bad absolute URI", 0);
            return;
        }
        size_t al = (size_t)(cb - hostport) - 1;
        if (al == 0 || al >= sizeof(hb)) {
            proto_fail_reply(s, 0);
            sess_kill(s, "http: bad absolute URI", 0);
            return;
        }
        memcpy(hb, hostport + 1, al);
        hb[al] = 0;
        if (cb[1] == ':') {
            hp = atoi(cb + 2);
            if (hp <= 0 || hp > 65535) {
                proto_fail_reply(s, 0);
                sess_kill(s, "http: bad absolute URI", 0);
                return;
            }
        }
        s->port = (uint16_t)hp;
        snprintf(s->host, sizeof(s->host), "%s", hb);
        s->dst_is_v6 = 1;
        s->have_dst_ip = 1;
        if (inet_pton(AF_INET6, hb, s->dst6) != 1) {
            s->dst_is_v6 = 0;
            s->have_dst_ip = 0;
        }
    } else {
        char hb[200];
        if (cfg_parse_bind(hostport, hb, sizeof(hb), &hp) == 0) {
            s->port = (uint16_t)hp;
            snprintf(s->host, sizeof(s->host), "%s", hb);
        } else {
            s->port = 80;
            snprintf(s->host, sizeof(s->host), "%s", hostport);
        }
        s->dst_is_v6 = 0;
        s->have_dst_ip = 0;
        {
            struct in_addr probe;
            if (inet_pton(AF_INET, s->host, &probe) == 1) {
                memcpy(s->dst_ip, &probe.s_addr, 4);
                s->have_dst_ip = 1;
            }
        }
    }

    /* rebuild the head: method path ver + hosts; tail (body) into req after new head */
    uint8_t out[WARPW_REQ_MAX];
    size_t off = 0;
    int have_host = 0;
    off += (size_t)snprintf((char *)out + off, sizeof(out) - off,
                            "%s %s %s\r\n", method, path, ver);
    /* original headers (after the request line) */
    uint8_t *h0 = s->req;
    while (*h0 && memcmp(h0, "\r\n", 2)) {
        uint8_t *le = (uint8_t *)strstr((char *)h0, "\r\n");
        if (!le) break;
        size_t ll = (size_t)(le - h0) + 2;
        if (!strncasecmp((char *)h0, "Host:", 5)) have_host = 1;
        if (strncasecmp((char *)h0, "Proxy-Connection:", 17) &&
            strncasecmp((char *)h0, "Proxy-Authorization:", 20)) {
            if (off + ll < sizeof(out)) { memcpy(out + off, h0, ll); off += ll; }
        }
        h0 += ll;
    }
    if (!have_host && off < sizeof(out) - 64) {
        if (s->dst_is_v6)
            off += (size_t)snprintf((char *)out + off, sizeof(out) - off,
                                    "Host: [%s]:%u\r\n", s->host, s->port);
        else
            off += (size_t)snprintf((char *)out + off, sizeof(out) - off,
                                    "Host: %s\r\n", hostport);
    }
    off += (size_t)snprintf((char *)out + off, sizeof(out) - off, "Connection: close\r\n");
    off += (size_t)snprintf((char *)out + off, sizeof(out) - off, "\r\n");
    /* tail body */
    if (tail_len && off + tail_len <= sizeof(out)) {
        memcpy(out + off, end + 4, tail_len);
        off += tail_len;
    }

    /* out -> inbuf (move into the client->tunnel staging) */
    if (off > sizeof(s->inbuf)) { sess_kill(s, "http head overflow", 0); return; }
    memcpy(s->inbuf, out, off);
    s->in_len = off;
    s->req_len = 0;
    if (!tun_up()) { s->state = SS_WAIT_TUNNEL; s->wait_since = now_ms(); return; }
    if (target_start(s) == 0) {
        /* inbuf goes into the pcb right after connected (see pcb_connected) */
    }
}

/* ---------------- client: receive and pump ---------------- */

static void tunnel_pump_client(struct session *s)
{
    struct tcp_pcb *pcb = (struct tcp_pcb *)s->pcb;
    if (!pcb || s->cli_fin || s->closing) return;

    /* flush staged data (http tail) */
    while (s->in_len) {
        size_t chunk = s->in_len > 1240 ? 1240 : s->in_len;
        err_t w = tcp_write(pcb, s->inbuf, (u16_t)chunk, TCP_WRITE_FLAG_COPY);
        if (w != ERR_OK) return; /* wait for pcb_sent */
        s->pending_ack += chunk;
        if (s->in_len > chunk)
            memmove(s->inbuf, s->inbuf + chunk, s->in_len - chunk);
        s->in_len -= chunk;
        tcp_output(pcb);
    }

    for (;;) {
        if (tcp_sndbuf(pcb) < 2 * TCP_MSS ||
            tcp_sndqueuelen(pcb) >= TCP_SND_QUEUELEN - 2) {
            /* backpressure: stop reading from the client */
            if (!s->backpressure) { s->backpressure = 1; sess_update_epoll(s); }
            return;
        }
        ssize_t n = x_read(s->fd, s->inbuf, TCP_MSS);
        if (n == 0) {
            s->cli_fin = 1;
            tcp_shutdown(pcb, 0, 1); /* FIN through the tunnel; keep reading */
            sess_update_epoll(s);
            sess_try_finish(s);
            return;
        }
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) return;
            sess_kill(s, "client read error", 0);
            return;
        }
        err_t w = tcp_write(pcb, s->inbuf, (u16_t)n, TCP_WRITE_FLAG_COPY);
        if (w != ERR_OK) {
            sess_kill(s, "tcp_write failed", 0);
            return;
        }
        s->pending_ack += (uint32_t)n;
        tcp_output(pcb);
        s->last_activity = now_ms();
    }
}

static void sess_proto_read(struct session *s)
{
    if (s->req_len >= sizeof(s->req)) {
        sess_kill(s, "request overflow", 0);
        return;
    }
    ssize_t n = x_read(s->fd, s->req + s->req_len, sizeof(s->req) - s->req_len);
    if (n == 0) {
        sess_destroy(s);
        return;
    }
    if (n < 0) {
        if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) return;
        sess_kill(s, "proto read error", 0);
        return;
    }
    s->req_len += (size_t)n;
    s->last_activity = now_ms();

    if (s->proto == SP_SOCKS5) socks_data(s);
    else http_data(s);
}

void sess_client_event(int fd, uint32_t events)
{
    struct session *s = NULL;
    for (int i = 0; i < WARPW_MAX_SESSIONS; i++) {
        if (g_sessions[i].used && g_sessions[i].fd == fd) { s = &g_sessions[i]; break; }
    }
    if (!s) { /* stale fd */
        close(fd);
        return;
    }
    if (events & (EPOLLERR | EPOLLHUP)) {
        sess_kill(s, "client hup", 0);
        return;
    }
    if (events & EPOLLOUT) {
        sess_flush_out(s);
        if (!s->used || s->closing) return;
    }
    if (events & EPOLLIN) {
        if (s->state == SS_TUNNEL) tunnel_pump_client(s);
        else if (s->state == SS_PROTO_HDR) sess_proto_read(s);
        else {
            /* between phases: only detect EOF */
            uint8_t tmp[64];
            ssize_t n = x_read(s->fd, tmp, sizeof(tmp));
            if (n == 0) { s->cli_fin = 1; sess_try_finish(s); }
        }
    }
}

void sess_accept(int lfd, int proto)
{
    for (;;) {
        struct sockaddr_in sa;
        socklen_t sl = sizeof(sa);
        int cfd = x_accept(lfd, (struct sockaddr *)&sa, &sl);
        if (cfd < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return;
            logf_w(LOG_E, "accept: %s", strerror(errno));
            return;
        }
        struct session *s = NULL;
        for (int i = 0; i < WARPW_MAX_SESSIONS; i++)
            if (!g_sessions[i].used) { s = &g_sessions[i]; break; }
        if (!s) {
            /* pool full - immediate refusal */
            static const char busy[] = "HTTP/1.1 503 Service Unavailable\r\n\r\n";
            (void)!x_write(cfd, busy, sizeof(busy) - 1);
            close(cfd);
            continue;
        }
        x_nonblock(cfd);
        int one = 1;
        setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof(one));

        memset(s, 0, sizeof(*s));
        s->used = 1;
        s->fd = cfd;
        s->proto = proto;
        s->socks_ver = 5;
        s->state = SS_PROTO_HDR;
        s->dns_slot = -1;
        s->dns_slot2 = -1;
        s->phase = 1;
        s->last_activity = now_ms();
        snprintf(s->peer, sizeof(s->peer), "%u.%u.%u.%u:%u",
                 (ntohl(sa.sin_addr.s_addr) >> 24) & 0xff,
                 (ntohl(sa.sin_addr.s_addr) >> 16) & 0xff,
                 (ntohl(sa.sin_addr.s_addr) >> 8) & 0xff,
                 ntohl(sa.sin_addr.s_addr) & 0xff,
                 ntohs(sa.sin_port));

        struct epoll_event ev;
        memset(&ev, 0, sizeof(ev));
        ev.events = EPOLLIN;
        ev.data.u64 = (((uint64_t)cfd) << 4) | 4;
        if (epoll_ctl(g_epfd, EPOLL_CTL_ADD, cfd, &ev) < 0) {
            sess_destroy(s);
            continue;
        }
        s->epollin_on = 1;
        logf_w(LOG_D, "session fd=%d %s proto=%s", cfd, s->peer,
               proto == SP_SOCKS5 ? "socks" : "http");
    }
}

/* ---------------- pcb_connected: tunnel connection established ---------------- */

static err_t pcb_connected(void *arg, struct tcp_pcb *tpcb, err_t err)
{
    struct tgt_attempt *at = (struct tgt_attempt *)arg;
    struct session *s = at ? at->s : NULL;
    if (!s || s->closing) return ERR_OK;
    if (err != ERR_OK) {
        if (at->role == 2) {
            s->pcb2 = NULL;
            if (s->attempts > 0) s->attempts--;
            return ERR_OK; /* primary attempt is still racing */
        }
        s->pcb = tpcb;
        if (s->attempts > 0) s->attempts--;
        if (s->state == SS_CONNECTING && target_failover(s))
            return ERR_OK;
        sess_kill(s, "connect error", 0);
        return ERR_OK;
    }

    /* winner - abort the other attempt if it is still alive */
    struct tcp_pcb *loser = (at->role == 2) ? (struct tcp_pcb *)s->pcb
                                            : (struct tcp_pcb *)s->pcb2;
    if (loser)
        pcb_detach_abort(loser);

    s->pcb = tpcb;
    s->pcb2 = NULL;
    s->attempts = 1;
    s->state = SS_TUNNEL;
    s->last_activity = now_ms();
    logf_w(LOG_D, "connected fd=%d -> %s:%u (v%d)", s->fd, s->host, s->port, at->fam);
    if (!s->have_dst_ip)
        tun_dns_set_order(s->host, at->fam); /* remember the winning family */
    proto_success_reply(s);

    /* http tail (body / rebuilt head) from inbuf */
    if (s->in_len) {
        size_t chunk = s->in_len > TCP_MSS ? TCP_MSS : s->in_len;
        if (tcp_write(tpcb, s->inbuf, (u16_t)chunk, TCP_WRITE_FLAG_COPY) == ERR_OK) {
            s->pending_ack += chunk;
            if (s->in_len > chunk)
                memmove(s->inbuf, s->inbuf + chunk, s->in_len - chunk);
            s->in_len -= chunk;
        }
        tcp_output(tpcb);
    }
    sess_update_epoll(s);
    return ERR_OK;
}

/* ---------------- sweep / abort / stall ---------------- */

void sess_sweep(uint32_t now)
{
    for (int i = 0; i < WARPW_MAX_SESSIONS; i++) {
        struct session *s = &g_sessions[i];
        if (!s->used || s->closing) continue;

        switch (s->state) {
            case SS_WAIT_TUNNEL:
                /* tunnel down is detected server-side (unanswered handshake
                 * initiations) - per-session timeouts are not counted */
                if (tun_up()) { target_start(s); break; }
                if (now - s->wait_since > WARPW_TUN_WAIT_MS) {
                    proto_fail_reply(s, 1);
                    sess_kill(s, "tunnel wait timeout", 0);
                }
                break;
            case SS_RESOLVING:
                /* DNS timeouts are client-side - not counted for fallback */
                if (now - s->wait_since > WARPW_DNS_WAIT_MS) {
                    proto_fail_reply(s, 1);
                    sess_kill(s, "dns timeout", 0);
                }
                break;
            case SS_CONNECTING:
                /* site connect timeouts say nothing about the WG server
                 * health (the site itself may be down) - not counted */
                if (g_af_mode == WARPW_AF_HE && !s->hb_second &&
                    ((s->af_primary == 6 && s->have_dst4) ||
                     (s->af_primary == 4 && s->have_dst6)) &&
                    (int32_t)(now - s->hb_deadline) >= 0) {
                    /* RFC 8305: the preferred family had its head start -
                     * start the second-family attempt in parallel */
                    s->hb_second = 1;
                    logf_w(LOG_D, "happy eyeballs: starting IPv%d attempt fd=%d",
                           s->af_primary == 6 ? 4 : 6, s->fd);
                    target_tcp_connect(s, s->af_primary == 6 ? 0 : 1, 2);
                    if (!s->used || s->closing) continue;
                }
                if (now - s->wait_since > WARPW_CONN_WAIT_MS) {
                    if (!s->have_dst_ip && !s->af_fell_back &&
                        ((g_af_mode == WARPW_AF_46 && s->af_primary == 4) ||
                         (g_af_mode == WARPW_AF_64 && s->af_primary == 6))) {
                        /* strict modes: one timeout is enough for the
                         * preferred family - try the other one */
                        if (s->pcb) {
                            pcb_detach_abort((struct tcp_pcb *)s->pcb);
                            s->pcb = NULL;
                        }
                        s->attempts = 0;
                        if (target_failover(s))
                            break;
                    }
                    proto_fail_reply(s, 1);
                    sess_kill(s, "connect timeout", 0);
                }
                break;
            default:
                break;
        }
        if (!s->used || s->closing) continue;

        if (now - s->last_activity > WARPW_IDLE_MS) {
            sess_kill(s, "idle timeout", 0);
            continue;
        }
        sess_try_finish(s);
    }
}

/* 1 - a tunneled session has queued data that the tunnel did not deliver
 * (no sent/acked progress) for longer than stall_ms */
int sess_stall_detected(uint32_t now, uint32_t stall_ms)
{
    for (int i = 0; i < WARPW_MAX_SESSIONS; i++) {
        struct session *s = &g_sessions[i];
        if (!s->used || s->closing || s->state != SS_TUNNEL) continue;
        if (s->pending_ack > 0 && now - s->last_activity > stall_ms) {
            logf_w(LOG_I, "stall: fd=%d -> %s:%u, %u bytes pending, no progress %u ms",
                   s->fd, s->host, s->port, s->pending_ack,
                   (unsigned)(now - s->last_activity));
            return 1;
        }
    }
    return 0;
}

void sess_abort_all(void)
{
    for (int i = 0; i < WARPW_MAX_SESSIONS; i++) {
        struct session *s = &g_sessions[i];
        if (s->used && !s->closing) sess_kill(s, "endpoint switch", 0);
    }
}

/* ---------------- listeners ---------------- */

static int make_listener(const char *bind_str)
{
    char ip[64];
    int port;
    if (cfg_parse_bind(bind_str, ip, sizeof(ip), &port)) {
        logf_w(LOG_E, "bad bind address '%s'", bind_str);
        return -1;
    }
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) { logf_w(LOG_E, "listen socket: %s", strerror(errno)); return -1; }
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof(one));
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    if (!strcmp(ip, "0.0.0.0") || ip[0] == 0)
        sa.sin_addr.s_addr = INADDR_ANY;
    else if (inet_pton(AF_INET, ip, &sa.sin_addr) != 1) {
        logf_w(LOG_E, "bad listener ip '%s'", ip);
        close(fd);
        return -1;
    }
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        int be = errno;
        if (be == EADDRINUSE)
            logf_w(LOG_E, "bind %s: address already in use "
                          "(another warpw instance is still running?)", bind_str);
        else
            logf_w(LOG_E, "bind %s: %s", bind_str, strerror(be));
        close(fd);
        return -1;
    }
    if (listen(fd, 16) < 0) {
        logf_w(LOG_E, "listen %s: %s", bind_str, strerror(errno));
        close(fd);
        return -1;
    }
    x_nonblock(fd);
    return fd;
}

int sess_init(const char *socks_bind, const char *http_bind, int epfd)
{
    g_epfd = epfd;
    memset(g_sessions, 0, sizeof(g_sessions));

    g_lfd_socks = make_listener(socks_bind);
    if (g_lfd_socks < 0) return -1;
    if (http_bind && http_bind[0]) {
        g_lfd_http = make_listener(http_bind);
        if (g_lfd_http < 0) return -1;
    }

    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN;
    ev.data.u64 = (((uint64_t)g_lfd_socks) << 4) | 1;
    if (epoll_ctl(g_epfd, EPOLL_CTL_ADD, g_lfd_socks, &ev)) return -1;
    if (g_lfd_http >= 0) {
        ev.data.u64 = (((uint64_t)g_lfd_http) << 4) | 2;
        if (epoll_ctl(g_epfd, EPOLL_CTL_ADD, g_lfd_http, &ev)) return -1;
    }
    return 0;
}
