/* Fallback: count of WG server failures within time minutes -> next endpoint
 * from the report file. Counted events are server-level only (unanswered
 * handshake initiations, session reset, UDP send errors, -r stall, dns-name
 * probe failures); DNS and per-site connect errors do not switch the endpoint.
 *
 * Liveness probe: WG keepalives are empty transport messages and servers
 * never answer them, so they cannot serve as a liveness check. Instead, when
 * [fallback] carries "dnsname=<name>", a real DNS query for that name is sent
 * through the tunnel on the keepalive timer (KeepaliveTimeout + a small
 * offset). An answer means the tunnel path works; no answer counts as a
 * server failure. Keepalives themselves keep being sent - they keep the
 * NAT/route state alive on the server side. */
#include "fallback.h"
#include "tunnel.h"
#include "session.h"
#include "log.h"

#include "lwip/sys.h"
#include "lwip/ip_addr.h"

#include <stdio.h>
#include <string.h>
#include <time.h>

#define FB_MAX_EVENTS   64
#define FB_PROBE_MS     8000   /* wait for handshake response after a switch */
#define FB_COOLDOWN_MS  30000  /* when all endpoints failed recently */

/* dns-name liveness probe */
#define FB_PROBE_ANSWER_MS   8000  /* safety net for a lost probe reply */
#define FB_PROBE_FIRST_MS    3000  /* first probe after the tunnel comes up */
#define FB_PROBE_OFFSET_MS   1000  /* keepalive timer + this offset */

static struct warpw_cfg g_fb;
static struct ep_list g_eps;
static int g_ep_idx = -1;          /* current index in g_eps */
static int g_enabled = 0;

/* sliding error window */
static uint32_t g_events[FB_MAX_EVENTS];
static int g_ev_head = 0, g_ev_n = 0;
static uint32_t g_last_switch_ms = 0;
static int g_switches_in_row = 0;

/* current endpoint probe */
static int  g_probing = 0;
static uint32_t g_probe_since = 0;

/* dns-name liveness probe state */
static char     g_dns_probe_name[128];
static int      g_dns_probe_v6 = 0;     /* probe AAAA when only v6 DNS servers are set */
static int      g_dns_probe_armed = 0;
static int      g_dns_probe_pending = 0;
static uint32_t g_dns_probe_since = 0;
static uint32_t g_dns_probe_next_ms = 0;
static int      g_dns_probe_slot = -1;

static uint32_t fb_now(void) { return sys_now(); }

void fb_switch_next(int announce);

static void dns_probe_cb(const char *name, void *ipaddr_void, void *arg)
{
    (void)name;
    (void)arg;
    const ip_addr_t *ip = (const ip_addr_t *)ipaddr_void;
    if (!ip || ip_addr_isany(ip)) {
        /* resolver gave up - count the failure right away */
        if (g_dns_probe_pending) {
            g_dns_probe_pending = 0;
            fb_server_failed("dns probe: no answer");
        }
        return;
    }
    if (g_dns_probe_pending) {
        g_dns_probe_pending = 0;
        logf_w(LOG_D, "fallback probe: dns answer received - tunnel path OK");
    }
}

static void dns_probe_tick(uint32_t now)
{
    if (!tun_up()) {
        /* while the tunnel is down the handshake machinery feeds the failure
         * counter; stop an in-flight probe so failures are not double-counted */
        if (g_dns_probe_pending) {
            g_dns_probe_pending = 0;
            tun_dns_cancel(g_dns_probe_slot);
            g_dns_probe_slot = -1;
        }
        g_dns_probe_next_ms = now + FB_PROBE_FIRST_MS;
        return;
    }

    if (g_dns_probe_pending) {
        if (now - g_dns_probe_since > FB_PROBE_ANSWER_MS) {
            /* safety net: the resolver callback never fired */
            g_dns_probe_pending = 0;
            tun_dns_cancel(g_dns_probe_slot);
            g_dns_probe_slot = -1;
            fb_server_failed("dns probe: no answer");
        }
        return;
    }

    if (now >= g_dns_probe_next_ms) {
        /* period mirrors KeepaliveTimeout with a small offset so the probe
         * does not collide with the keepalive packet itself */
        uint32_t period_ms = (uint32_t)g_fb.keepalive * 1000u + FB_PROBE_OFFSET_MS;
        if (period_ms < 5000u) period_ms = 5000u;  /* floor: be gentle to the resolver */
        g_dns_probe_next_ms = now + period_ms;
        int slot = tun_probe_dns(g_dns_probe_name, g_dns_probe_v6, dns_probe_cb, NULL);
        if (slot >= 0) {
            g_dns_probe_slot = slot;
            g_dns_probe_pending = 1;
            g_dns_probe_since = now;
        } else {
            g_dns_probe_next_ms = now + 2000u; /* slot exhausted - retry shortly */
        }
    }
}

int fb_init(const struct warpw_cfg *cfg)
{
    g_fb = *cfg;
    logf_w(LOG_D, "fb_init: enabled=%d file0=%c file='%s'", cfg->fb_enabled, cfg->fb_file[0], cfg->fb_file);
    g_enabled = cfg->fb_enabled && cfg->fb_file[0];
    if (!g_enabled) {
        logf_w(LOG_I, "fallback disabled (no [fallback] section)");
        return 0;
    }
    if (cfg_parse_report(cfg->fb_file, cfg->fb_speed_only, &g_eps)) {
        logf_w(LOG_E, "fallback file unavailable, fallback disabled");
        g_enabled = 0;
        return 0;
    }
    logf_w(LOG_I, "fallback armed: %d errors in %d min -> next endpoint%s",
           cfg->fb_count, cfg->fb_time_min,
           cfg->fb_speed_only ? " (speed-only)" : "");

    if (cfg->fb_dnsname[0]) {
        snprintf(g_dns_probe_name, sizeof(g_dns_probe_name), "%s", cfg->fb_dnsname);
        g_dns_probe_v6 = (cfg->dns_n == 0 && cfg->dns6_n > 0) ? 1 : 0;
        g_dns_probe_armed = 1;
        g_dns_probe_next_ms = fb_now() + FB_PROBE_FIRST_MS;
        logf_w(LOG_I, "fallback liveness probe: dns '%s' every %d s "
                      "(keepalive timer + %d ms; keepalives keep flowing)",
               g_dns_probe_name, cfg->keepalive, (int)FB_PROBE_OFFSET_MS);
    }
    return 0;
}

void fb_server_failed(const char *reason)
{
    if (!g_enabled) return;
    uint32_t now = fb_now();
    g_events[(g_ev_head + g_ev_n) % FB_MAX_EVENTS] = now;
    if (g_ev_n < FB_MAX_EVENTS) g_ev_n++;
    else g_ev_head = (g_ev_head + 1) % FB_MAX_EVENTS;

    /* time-minute window */
    uint32_t win = (uint32_t)g_fb.fb_time_min * 60u * 1000u;
    int recent = 0;
    for (int i = 0; i < g_ev_n; i++) {
        uint32_t t = g_events[(g_ev_head + i) % FB_MAX_EVENTS];
        if (now - t <= win) recent++;
    }
    logf_w(LOG_I, "tunnel failure #%d/%d (%s)", recent, g_fb.fb_count, reason);
    if (recent < g_fb.fb_count) return;

    /* threshold reached - switch */
    g_ev_n = g_ev_head = 0;
    fb_switch_next(1);
}

/* pick the next endpoint */
static void pick_next(void)
{
    if (!g_eps.n) return;
    for (int tries = 0; tries < g_eps.n; tries++) {
        g_ep_idx = (g_ep_idx + 1) % g_eps.n;
        const char *ip = g_eps.v[g_ep_idx].ip;
        uint16_t port = g_eps.v[g_ep_idx].port;
        tun_switch_endpoint(ip, port);
        g_probing = 1;
        g_probe_since = fb_now();
        return;
    }
}

void fb_switch_next(int announce)
{
    if (!g_enabled || !g_eps.n) return;
    uint32_t now = fb_now();
    if (g_switches_in_row >= (int)g_eps.n && now - g_last_switch_ms < FB_COOLDOWN_MS) {
        logf_w(LOG_I, "all %d endpoints failed recently, cooldown", g_eps.n);
        return;
    }
    if (announce) {
        logf_w(LOG_I, "fallback threshold reached, switching endpoint (was %s)",
               tun_cur_endpoint());
    }
    pick_next();
    g_last_switch_ms = now;
    g_switches_in_row++;
}

void fb_tick(uint32_t now)
{
    if (!g_enabled) return;

    /* reset the consecutive-switch counter once a minute */
    if (g_switches_in_row && now - g_last_switch_ms > 60000u)
        g_switches_in_row = 0;

    /* dns-name liveness probe (runs on the keepalive timer) */
    if (g_dns_probe_armed)
        dns_probe_tick(now);

    if (g_probing) {
        if (tun_up()) {
            logf_w(LOG_I, "probe OK: endpoint %s is up", tun_cur_endpoint());
            g_probing = 0;
            g_switches_in_row = 0;
        } else if (now - g_probe_since > FB_PROBE_MS) {
            logf_w(LOG_I, "probe FAIL: endpoint %s did not answer", tun_cur_endpoint());
            g_probing = 0;
            fb_switch_next(0);
        }
    }
}
