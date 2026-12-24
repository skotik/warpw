/* Tunnel: lwIP + wireguard-lwip + UDP socket + obfuscation + DNS. */
#ifndef WARPW_TUNNEL_H
#define WARPW_TUNNEL_H

#include "config.h"
#include <stdint.h>

/* Initialize the stack, WG netif, UDP socket. 0 = ok. */
int  tun_init(struct warpw_cfg *cfg);

/* Store the main epoll fd (used to rebind the UDP socket on re-establish) */
void tun_set_epfd(int epfd);

/* Readable UDP socket for epoll */
int  tun_udp_fd(void);

/* Handle incoming UDP datagrams (called from the event loop) */
void tun_udp_readable(void);

/* Tunnel is up (valid WG session)? */
int  tun_up(void);

/* Asynchronous DNS through the tunnel, single address family.
 * want_v6: 0 = A records, 1 = AAAA records. Returns a slot (>=0) or -1.
 * cb may be called synchronously (ipaddr_void points to an ip_addr_t valid
 * only inside cb; NULL ipaddr = family absent or resolver failure).
 * On session close always tun_dns_cancel(slot). */
int  tun_resolve_family(const char *name, int want_v6,
                        void (*cb)(const char *name, void *ipaddr_void, void *arg), void *arg);
void tun_dns_cancel(int slot);

/* Dual-family resolve (Happy Eyeballs): A and AAAA are queried in parallel.
 * cb fires when BOTH queries have settled, or when one family has a usable
 * result and the other is still pending after WARPW_HE_DNS_MS (grace timer
 * inside tunnel.c). NULL argument = that family is absent or failed.
 * Returns a slot (>=0) or -1. */
int  tun_resolve2(const char *name,
                  void (*cb)(const char *name, const void *v4, const void *v6, void *arg),
                  void *arg);
void tun_dns_cancel2(int slot);

/* Liveness probe resolve (fallback): always a real DNS query through the
 * tunnel - both the warpw cache and the lwIP resolver cache are bypassed,
 * and the result is not cached. Returns a slot (>=0) or -1. */
int  tun_probe_dns(const char *name, int want_v6,
                   void (*cb)(const char *name, void *ipaddr_void, void *arg), void *arg);

/* Endpoint switch (fallback): tear down WG session, new handshake, probe. */
int  tun_switch_endpoint(const char *ip, uint16_t port);

/* Channel stability mode: re-establish the WG session on the same endpoint
 * with a fresh UDP socket (new local 5-tuple). Keeps lwIP TCP sessions. */
int  tun_reestablish(void);

/* Stats for logs */
uint32_t tun_rx_ms(void);           /* time of the last UDP receive */
const char *tun_cur_endpoint(void); /* "ip:port" of the current endpoint */

#endif
