/* Logging: stderr / file / syslog sinks. Single-threaded, static buffers. */
#include "log.h"
#include "oscompat.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#ifndef _WIN32
#include <sys/syslog.h>
#else
/* syslog priorities used by warpw (values match the POSIX syslog.h) */
#define LOG_ERR     3
#define LOG_INFO    6
#define LOG_DEBUG   7
#endif

int g_log_level = 1;
int g_log_dns = 0;

static FILE *g_fp = NULL;
static char g_log_path[512];
static int g_use_syslog = 0;
static int g_syslog_open = 0;

static const char *lvl_tag(int lvl)
{
    switch (lvl) {
        case LOG_E: return "ERR";
        case LOG_I: return "INF";
        case LOG_D: return "DBG";
        case LOG_T: return "TRC";
        default: return "?";
    }
}

static int lvl_syslog_prio(int lvl)
{
    switch (lvl) {
        case LOG_E: return LOG_ERR;
        case LOG_I: return LOG_INFO;
        case LOG_D: return LOG_DEBUG;
        case LOG_T: return LOG_DEBUG; /* syslog has no trace - fold into debug */
        default: return LOG_INFO;
    }
}

int log_set_file(const char *path)
{
    FILE *f = fopen(path, "a");
    if (!f) return -1;
    if (g_fp) fclose(g_fp);
    g_fp = f;
    snprintf(g_log_path, sizeof(g_log_path), "%s", path);
    g_use_syslog = 0;
    return 0;
}

/* Reopen the log file (SIGHUP / rotation). No-op for syslog and stderr. */
int log_reopen(void)
{
    if (g_use_syslog || !g_log_path[0]) return 0;
    FILE *f = fopen(g_log_path, "a");
    if (!f) return -1;
    if (g_fp) fclose(g_fp);
    g_fp = f;
    return 0;
}

void log_set_syslog(void)
{
#ifndef _WIN32
    if (!g_syslog_open) {
        openlog("warpw", LOG_PID | LOG_NDELAY, LOG_DAEMON);
        g_syslog_open = 1;
    }
    g_use_syslog = 1;
    if (g_fp) { fclose(g_fp); g_fp = NULL; }
#else
    /* no syslog on Windows - keep the previous sink */
    logf_w(LOG_I, "syslog is not available on this platform, keeping previous log sink");
#endif
}

void log_close(void)
{
    if (g_fp) { fclose(g_fp); g_fp = NULL; }
    g_log_path[0] = 0;
#ifndef _WIN32
    if (g_syslog_open) {
        closelog();
        g_syslog_open = 0;
    }
#endif
    g_use_syslog = 0;
}

void logf_w(int lvl, const char *fmt, ...)
{
    static char msg[1024];
    va_list ap;
    size_t off;

    if (lvl > g_log_level) return;

    off = (size_t)snprintf(msg, sizeof(msg), "warpw %s: ", lvl_tag(lvl));
    if (off < sizeof(msg)) {
        va_start(ap, fmt);
        vsnprintf(msg + off, sizeof(msg) - off, fmt, ap);
        va_end(ap);
    }
    msg[sizeof(msg) - 1] = 0;

#ifndef _WIN32
    if (g_use_syslog) {
        syslog(lvl_syslog_prio(lvl), "%s", msg);
        return;
    }
#endif
    if (g_fp) {
        char ts[32];
        time_t t = time(NULL);
        struct tm tmv;
        localtime_r(&t, &tmv);
        strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", &tmv);
        fprintf(g_fp, "%s %s\n", ts, msg);
        fflush(g_fp);
        return;
    }
    fprintf(stderr, "%s\n", msg);
}
