/* warpw - userspace SOCKS4/4a/5 and HTTP proxy over WireGuard (no TUN).
 * lwIP + wireguard-lwip + AWG v3 obfuscation (junk packets I1..I5, Jc/Jmin/
 * Jmax, S1..S4 paddings, H1..H4 header ranges, header protection) + endpoint
 * fallback + channel stability mode.
 *
 * Build/run:  warpw [-x 0|1|2|3] [-d] [-l FILE|syslog] [-m MTU] [-r SEC] [-n] config.conf
 */
#define WARPW_VERSION "1.5.4-dev"

#include "log.h"
#include "config.h"
#include "tunnel.h"
#include "session.h"
#include "fallback.h"
#include "oscompat.h"

#ifndef _WIN32
#include <sys/epoll.h>
#include <unistd.h>
#endif

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "lwip/timeouts.h"
#include "lwip/sys.h"

#define MAX_EVENTS 64
#define STAB_COOLDOWN_MS 10000u

static volatile sig_atomic_t g_stop = 0;
static volatile sig_atomic_t g_hup = 0;
static uint32_t g_stall_ms = 0; /* 0 = channel stability mode disabled */

static void on_signal(int sig)
{
    (void)sig;
    g_stop = 1;
}

static void on_hup(int sig)
{
    (void)sig;
    g_hup = 1;
}

static void usage(const char *argv0)
{
    fprintf(stderr,
            "warpw " WARPW_VERSION " - SOCKS4/4a/5 and HTTP proxy over WireGuard "
            "(userspace, no TUN)\n"
            "usage: %s [options] <config.conf>\n"
            "  -x 0|1|2|3 log level: 0 errors, 1 info, 2 debug, 3 trace\n"
            "             (trace = per-packet tunnel tx/rx records, debug =\n"
            "             handshakes, keepalives, rekeys, session events)\n"
            "  -d         run in background (daemon); console output suppressed\n"
            "  -l PATH    write logs to PATH; use \"-l syslog\" to log via syslog\n"
            "             (SIGHUP reopens the file, e.g. after log rotation)\n"
            "  -m N       tunnel MTU, overrides config (default %d, max %d)\n"
            "  -r SEC     channel stability mode (no default): re-establish the\n"
            "             tunnel session when a connection stops making progress\n"
            "             for SEC seconds; each event also counts as a server\n"
            "             failure for [fallback], so after several events within\n"
            "             the window the next endpoint is used\n"
            "  -ipv N     destination address family: 0 = auto (default),\n"
            "             4 = IPv4 only, 6 = IPv6 only, 46 = IPv4 first with\n"
            "             IPv6 fallback, 64 = IPv6 first with IPv4 fallback.\n"
            "             Auto is Happy Eyeballs RFC 8305: query A and AAAA at\n"
            "             the same time, connect over the family that won last\n"
            "             time (IPv6 first), and also start the other family in\n"
            "             parallel after %d ms - first established connection wins\n"
            "  -spare [N] experimental: keep up to N spare connections to recently\n"
            "             used hosts (speculative pre-connect - the next request\n"
            "             to the same host gets an already established connection\n"
            "             and skips DNS+handshake). Global cap across ALL hosts;\n"
            "             unused spares close after %u s. N optional: default 2,\n"
            "             hard max %d. Without the flag behavior is unchanged\n"
            "  -n         log DNS names being resolved (debugging aid)\n"
            "  -h         this help\n",
            argv0, WARPW_DEFAULT_MTU, WARPW_MAX_MTU, WARPW_HE_DELAY_MS,
            (unsigned)(WARPW_SPARE_TTL_MS / 1000u), 4);
}

/* fork twice, detach from the terminal, stdio -> /dev/null.
 * Current directory is kept so relative config/fallback paths still work.
 * POSIX only - on Windows the process stays in the foreground. */
static int daemonize(void)
{
#ifndef _WIN32
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid > 0) _exit(0);          /* parent leaves immediately */
    if (setsid() < 0) return -1;
    signal(SIGHUP, SIG_IGN);
    pid = fork();
    if (pid < 0) return -1;
    if (pid > 0) _exit(0);          /* first child leaves */
    int nul = open("/dev/null", O_RDWR);
    if (nul >= 0) {
        dup2(nul, 0);
        dup2(nul, 1);
        dup2(nul, 2);
        if (nul > 2) close(nul);
    }
    return 0;
#else
    return 0;
#endif
}

int main(int argc, char **argv)
{
    const char *cfg_path = NULL;
    const char *log_target = NULL;
    int want_daemon = 0;
    int cli_mtu = 0;

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "-x") && i + 1 < argc) {
            g_log_level = atoi(argv[++i]);
            if (g_log_level < 0 || g_log_level > 3) g_log_level = 1;
        } else if (!strcmp(argv[i], "-l") && i + 1 < argc) {
            log_target = argv[++i];
        } else if (!strcmp(argv[i], "-m") && i + 1 < argc) {
            cli_mtu = atoi(argv[++i]);
        } else if (!strcmp(argv[i], "-r")) {
            /* no default: an explicit stall timeout in seconds is required */
            if (i + 1 >= argc || argv[i + 1][0] < '0' || argv[i + 1][0] > '9') {
                fprintf(stderr, "warpw: -r requires a value in seconds\n");
                usage(argv[0]);
                return 1;
            }
            int sec = atoi(argv[++i]);
            if (sec < 1) sec = 1;
            if (sec > 600) sec = 600;
            g_stall_ms = (uint32_t)sec * 1000u;
        } else if (!strcmp(argv[i], "-n")) {
            g_log_dns = 1;
        } else if (!strcmp(argv[i], "-ipv") && i + 1 < argc) {
            /* destination address family: 0 = auto (Happy Eyeballs, the
             * default), 4, 6, 46, 64 */
            int n = atoi(argv[++i]);
            switch (n) {
                case 4:  g_af_mode = WARPW_AF_4;  break;
                case 6:  g_af_mode = WARPW_AF_6;  break;
                case 46: g_af_mode = WARPW_AF_46; break;
                case 64: g_af_mode = WARPW_AF_64; break;
                case 0:  g_af_mode = WARPW_AF_HE; break;
                default:
                    fprintf(stderr, "warpw: -ipv: expected 0, 4, 6, 46 or 64\n");
                    usage(argv[0]);
                    return 1;
            }
        } else if (!strcmp(argv[i], "-ipv")) {
            fprintf(stderr, "warpw: -ipv requires a value (0, 4, 6, 46 or 64)\n");
            usage(argv[0]);
            return 1;
        } else if (!strcmp(argv[i], "-spare")) {
            /* speculative pre-connect pool, opt-in; the numeric value is
             * optional: bare flag = default cap, values above 4 are clamped,
             * -spare 0 disables the pool (same as omitting the flag) */
            int n = 2;
            if (i + 1 < argc && argv[i + 1][0] >= '0' && argv[i + 1][0] <= '9')
                n = atoi(argv[++i]);
            if (n < 0) n = 0;
            if (n > 4) {
                fprintf(stderr, "warpw: -spare: cap %d exceeds the hard max 4, clamped\n", n);
                n = 4;
            }
            g_spare_cap = n;
        } else if (!strcmp(argv[i], "-d")) {
            want_daemon = 1;
        } else if (!strcmp(argv[i], "-h") || !strcmp(argv[i], "--help")) {
            usage(argv[0]);
            return 0;
        } else if (!strcmp(argv[i], "-v") || !strcmp(argv[i], "--version")) {
            fprintf(stderr, "warpw " WARPW_VERSION "\n");
            return 0;
        } else if (argv[i][0] == '-') {
            usage(argv[0]);
            return 1;
        } else {
            cfg_path = argv[i];
        }
    }
    if (!cfg_path) {
        usage(argv[0]);
        return 1;
    }

    if (log_target) {
        if (!strcasecmp(log_target, "syslog")) {
            log_set_syslog();
        } else if (log_set_file(log_target)) {
            fprintf(stderr, "warpw: cannot open log file '%s'\n", log_target);
            return 1;
        }
    }

    static struct warpw_cfg cfg; /* large struct (I1 templates) - not on stack */
    if (cfg_load(cfg_path, &cfg))
        return 1;

    /* effective MTU: command line > config > default */
    const char *mtu_src = "default";
    if (cli_mtu > 0) {
        if (cli_mtu < 576 || cli_mtu > WARPW_MAX_MTU) {
            logf_w(LOG_E, "-m out of range (576..%d)", WARPW_MAX_MTU);
            return 1;
        }
        cfg.mtu = cli_mtu;
        mtu_src = "command line";
    } else if (cfg.mtu > 0) {
        mtu_src = "config";
    } else {
        cfg.mtu = WARPW_DEFAULT_MTU;
    }

    logf_w(LOG_I, "warpw " WARPW_VERSION " starting (pid %d)", (int)getpid());
    logf_w(LOG_I, "config: socks=%s http=%s address=%s%s%s",
           cfg.socks_bind, cfg.http_bind[0] ? cfg.http_bind : "-",
           cfg.addr, cfg.addr_v6[0] ? " + " : "", cfg.addr_v6[0] ? cfg.addr_v6 : "");
    logf_w(LOG_I, "mtu=%d (%s)", cfg.mtu, mtu_src);
    {
        char dnslist[200];
        dnslist[0] = 0;
        size_t off = 0;
        for (int i = 0; i < cfg.dns_n; i++)
            off += (size_t)snprintf(dnslist + off, sizeof(dnslist) - off, "%s, ", cfg.dns_v4[i]);
        for (int i = 0; i < cfg.dns6_n; i++)
            off += (size_t)snprintf(dnslist + off, sizeof(dnslist) - off, "%s, ", cfg.dns_v6[i]);
        if (off >= 2) dnslist[off - 2] = 0;
        logf_w(LOG_I, "dns servers: %s (queried through the tunnel)",
               dnslist[0] ? dnslist : "-");
    }
    logf_w(LOG_I, "junk: Jc=%d Jmin=%d Jmax=%d, signature packets: %d",
           cfg.jc, cfg.jmin, cfg.jmax, cfg.tpl_n);
    if (g_stall_ms)
        logf_w(LOG_I, "channel stability mode enabled (stall timeout %u s)",
               (unsigned)(g_stall_ms / 1000u));
    if (g_log_dns)
        logf_w(LOG_I, "dns name logging enabled");
    switch (g_af_mode) {
        case WARPW_AF_4:
            logf_w(LOG_I, "address family: IPv4 only");
            break;
        case WARPW_AF_6:
            logf_w(LOG_I, "address family: IPv6 only");
            break;
        case WARPW_AF_46:
            logf_w(LOG_I, "address family: IPv4 first, IPv6 fallback");
            break;
        case WARPW_AF_64:
            logf_w(LOG_I, "address family: IPv6 first, IPv4 fallback");
            break;
        default:
            logf_w(LOG_I, "address family: Happy Eyeballs (auto: the family "
                          "that won last time first, the second one joins "
                          "after %d ms)", WARPW_HE_DELAY_MS);
            break;
    }

    if (g_spare_cap > 0)
        logf_w(LOG_I, "spare pool: enabled (cap %d, ttl %u s) - experimental",
               g_spare_cap, (unsigned)(WARPW_SPARE_TTL_MS / 1000u));

    if (want_daemon && daemonize()) {
        logf_w(LOG_E, "daemonize failed");
        return 1;
    }

    if (x_winsock_init()) {
        logf_w(LOG_E, "winsock init failed");
        return 1;
    }

    int epfd = epoll_create(1); /* old API - platform compatibility */
    if (epfd < 0) {
        logf_w(LOG_E, "epoll_create: %s", strerror(errno));
        return 1;
    }

    if (tun_init(&cfg))
        return 1;

    /* tunnel UDP socket -> epoll (tag 3) */
    tun_set_epfd(epfd);
    {
        struct epoll_event ev;
        memset(&ev, 0, sizeof(ev));
        ev.events = EPOLLIN;
        ev.data.u64 = (((uint64_t)tun_udp_fd()) << 4) | 3;
        if (epoll_ctl(epfd, EPOLL_CTL_ADD, tun_udp_fd(), &ev)) {
            logf_w(LOG_E, "epoll add udp: %s", strerror(errno));
            return 1;
        }
    }

    if (sess_init(cfg.socks_bind, cfg.http_bind, epfd))
        return 1;
    fb_init(&cfg);

    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
#ifndef _WIN32
    signal(SIGPIPE, SIG_IGN);
    /* after daemonize() (which ignores SIGHUP while detaching) reinstall the
     * handler so 'kill -HUP' reopens the log file */
    signal(SIGHUP, on_hup);
#else
    /* SIGPIPE/SIGHUP do not exist on Windows; sockets report errors directly */
#endif

    logf_w(LOG_I, "warpw running (pid %d)", (int)getpid());

    struct epoll_event evs[MAX_EVENTS];
    uint32_t last_fb_tick = 0;
    uint32_t last_reest = 0;

    while (!g_stop) {
        /* timeout: minimum of lwIP sleeptime and 250 ms */
        int tmo = (int)sys_timeouts_sleeptime();
        if (tmo < 0 || tmo > 250) tmo = 250;

        int n = epoll_wait(epfd, evs, MAX_EVENTS, tmo);
        sys_check_timeouts(); /* lwIP ticks: WG 400ms, TCP retrans, DNS */

        for (int i = 0; i < n; i++) {
            uint64_t tag = evs[i].data.u64;
            int fd = (int)(tag >> 4);
            switch (tag & 0xF) {
                case 1:
                    sess_accept(fd, SP_SOCKS5);
                    break;
                case 2:
                    sess_accept(fd, SP_HTTP);
                    break;
                case 3:
                    tun_udp_readable();
                    break;
                case 4:
                    sess_client_event(fd, evs[i].events);
                    break;
                default:
                    break;
            }
        }

        /* log file reopen on SIGHUP (log rotation) */
        if (g_hup) {
            g_hup = 0;
            if (log_reopen() == 0)
                logf_w(LOG_I, "log file reopened (SIGHUP)");
            else
                logf_w(LOG_E, "log file reopen failed");
        }

        uint32_t now = sys_now();
        sess_sweep(now);

        /* channel stability mode: fresh tunnel session on repeated stalls;
         * the event also feeds the fallback error counter */
        if (g_stall_ms && tun_up() &&
            now - last_reest >= STAB_COOLDOWN_MS &&
            sess_stall_detected(now, g_stall_ms)) {
            last_reest = now;
            tun_reestablish();
            fb_server_failed("channel stability stall");
        }

        if (now - last_fb_tick >= 1000u) {
            last_fb_tick = now;
            fb_tick(now);
        }
    }

    logf_w(LOG_I, "shutting down");
    sess_abort_all();
    x_epoll_close(epfd);
    log_close();
    return 0;
}
