/* Sessions: static pool, epoll, symmetric shutdown client_fd <-> lwIP pcb,
 * backpressure, idle timeout, SOCKS4/4a/5 and HTTP protocols. */
#ifndef WARPW_SESSION_H
#define WARPW_SESSION_H

#include <stdint.h>
#include <stddef.h>

struct pbuf;                    /* lwIP, full type in lwip/pbuf.h */

#define WARPW_MAX_SESSIONS 64
#define WARPW_SESS_BUF     8192
#define WARPW_REQ_MAX      8192
#define WARPW_IDLE_MS      120000   /* 2 minutes without traffic - kill */
#define WARPW_TUN_WAIT_MS  8000     /* wait for tunnel to come up */
#define WARPW_DNS_WAIT_MS  10000
#define WARPW_CONN_WAIT_MS 10000    /* tcp connect inside the tunnel */
#define WARPW_HE_DELAY_MS  250      /* RFC 8305: head start for the preferred family */
#define WARPW_HE_DNS_MS    1500     /* dual resolve: proceed with the first result */
#define WARPW_SPARE_TTL_MS 20000u   /* idle spare connection lifetime (-spare) */

/* Speculative spare pool (-spare): total spare connections across all
 * hosts, 0 = disabled (default, zero footprint). */
extern int g_spare_cap;

enum sproto { SP_SOCKS5, SP_HTTP };

/* Destination address family selection (-ipv; default = HE) */
enum af_mode {
    WARPW_AF_HE,       /* Happy Eyeballs RFC 8305: dual resolve, try IPv6,
                        * after WARPW_HE_DELAY_MS also try IPv4 in parallel,
                        * first established connection wins */
    WARPW_AF_4,        /* IPv4 only */
    WARPW_AF_6,        /* IPv6 only */
    WARPW_AF_46,       /* IPv4 first, IPv6 fallback on resolve/connect fail */
    WARPW_AF_64        /* IPv6 first, IPv4 fallback on resolve/connect fail */
};
extern int g_af_mode;

enum sstate {
    SS_PROTO_HDR,      /* reading greeting/request (SOCKS) or head (HTTP) */
    SS_WAIT_TUNNEL,    /* waiting for WG to come up (after request parsed) */
    SS_RESOLVING,      /* DNS through the tunnel */
    SS_CONNECTING,     /* tcp_connect inside the tunnel */
    SS_TUNNEL,         /* pumping data */
    SS_DEAD
};

/* tcp callback tag: session + which attempt (1 primary / 2 secondary) */
struct tgt_attempt {
    struct session *s;
    int role;
    int fam;                    /* 4 or 6, for logs */
};

struct session {
    int used;
    int fd;                     /* client socket, -1 when closed */

    int proto;                  /* enum sproto */
    int socks_ver;              /* 4 or 5, only for SP_SOCKS5 */
    int state;                  /* enum sstate */
    int phase;                  /* SOCKS5: 1 - greeting, 2 - request */

    /* staging client->tunnel */
    uint8_t inbuf[WARPW_SESS_BUF];
    size_t  in_len;             /* http tail awaiting connection */
    int     backpressure;       /* 1 - EPOLLIN removed */

    /* staging tunnel->client: lwIP pbuf queue (delivered by tcp_recv) +
     * staging buffer for the client socket write (heap, allocated on first
     * data, TCP_WND bytes). tcp_recved() is credited only as pbufs are
     * consumed - the advertised window bounds the queue. */
    struct pbuf *rx_head;       /* first queued chain, NULL = queue empty */
    struct pbuf *rx_tail;       /* last queued chain */
    size_t       rx_bytes;      /* bytes currently queued */
    uint8_t     *outbuf;        /* staging buffer (TCP_WND bytes, malloc'd) */
    size_t       out_off, out_len;

    /* protocol buffer (request heads) */
    uint8_t req[WARPW_REQ_MAX];
    size_t  req_len;

    int  tun_fin;               /* 1 - server closed (tcp_recv NULL) */
    int  cli_fin;               /* 1 - client closed (read()==0) */
    int  closing;
    int  dns_slot;              /* tun_resolve_family slot, -1 when none */
    int  dns_slot2;             /* tun_resolve2 (dual) slot, -1 when none */
    int  epollin_on;
    int  have_dst_ip;           /* literal target address from the client */
    int  dst_is_v6;             /* family of the literal / last connect */
    int  have_dst4, have_dst6;  /* resolved addresses of both families */
    int  af_fell_back;          /* strict modes: other family already tried */
    int  af_primary;            /* 0/4/6 - family of the primary attempt */
    int  attempts;              /* live connecting pcbs */
    int  hb_second;             /* HE: secondary (IPv4) attempt started */
    uint32_t hb_deadline;       /* HE: when to start the IPv4 attempt */
    uint16_t port;
    uint8_t dst_ip[4];          /* target IPv4 (big-endian) */
    uint8_t dst6[16];           /* target IPv6 (network order) */
    void *pcb;                  /* primary struct tcp_pcb* (lwIP) */
    void *pcb2;                 /* secondary (HE race) pcb, NULL otherwise */
    struct tgt_attempt at1, at2;/* callback tags living inside the session */
    uint32_t pending_ack;       /* bytes queued to pcb, not yet sent/acked */
    uint32_t last_activity;
    uint32_t wait_since;        /* start of SS_WAIT_TUNNEL/SS_RESOLVING/SS_CONNECTING */

    char host[264];             /* target domain/ip for logs */
    char peer[48];              /* client addr for logs */
};

/* Initialize listeners (socks, http), add to epoll. 0 = ok. */
int  sess_init(const char *socks_bind, const char *http_bind, int epfd);

/* epoll event handlers */
void sess_accept(int lfd, int proto);
void sess_client_event(int fd, uint32_t events);

/* Periodic pass: timeouts, waiting sessions, closing */
void sess_sweep(uint32_t now);

/* 1 - some tunneled session has unacked data and no progress for stall_ms */
int  sess_stall_detected(uint32_t now, uint32_t stall_ms);

/* Kill all tunneled sessions (on endpoint switch) */
void sess_abort_all(void);

#endif
