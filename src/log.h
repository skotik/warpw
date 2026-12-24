/* warpw - userspace SOCKS4/4a/5 and HTTP proxy over WireGuard (no TUN):
 * lwIP + wireguard-lwip + AWG-style obfuscation + endpoint fallback.
 * Target platform: Linux 2.6.x, armv7 soft-float, musl. */
#ifndef WARPW_LOG_H
#define WARPW_LOG_H

#define LOG_E 0
#define LOG_I 1
#define LOG_D 2
#define LOG_T 3   /* trace: per-packet tx/rx records */

extern int g_log_level;   /* 0 = errors only, 1 = info, 2 = debug, 3 = trace */
extern int g_log_dns;     /* 1 = log DNS names at info level (-n) */

/* Sink selection: stderr by default; -l PATH switches to a file;
 * "-l syslog" switches to syslog(LOG_DAEMON). */
int  log_set_file(const char *path);  /* 0 = ok */
void log_set_syslog(void);
int  log_reopen(void);                /* reopen the file on SIGHUP, 0 = ok */
void log_close(void);

void logf_w(int lvl, const char *fmt, ...);

#endif
