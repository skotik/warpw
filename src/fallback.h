/* Fallback manager: count errors within time minutes -> switch endpoint from file.
 *
 * Liveness probe: WG keepalives get no answers from the server, so the
 * tunnel path is checked with a real DNS query for [fallback] dnsname=...
 * sent through the tunnel on the keepalive timer; a missing answer counts
 * as a server failure. Keepalives keep being sent (they hold the NAT/route
 * state on the server). */
#ifndef WARPW_FALLBACK_H
#define WARPW_FALLBACK_H

#include "config.h"
#include <stdint.h>

/* Load fallback config + endpoint file. 0 = ok/disabled, -1 = fatal absence. */
int  fb_init(const struct warpw_cfg *cfg);

/* Count a server-level failure (WG server unreachable: unanswered handshake
 * initiations, session reset, hard UDP send errors, -r stall events, failed
 * dns-name probes).
 * DNS and per-site connect errors are deliberately NOT counted here. */
void fb_server_failed(const char *reason);

/* Periodic tick (once per second from the main loop): dns-name probe timer,
 * probe timeouts, watchdog */
void fb_tick(uint32_t now);

#endif
