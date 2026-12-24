/* Platform compatibility layer.
 *
 * On POSIX/Linux this header only provides a few trivial static inline
 * helpers and nothing extra is compiled into the binary.
 * On Windows (_WIN32) the POSIX network/system calls used by warpw are
 * mapped through macros and small helpers (oscompat_win.c, compiled only
 * there) so the Linux build carries no compatibility code at all:
 *   - Winsock replaces the POSIX socket API (socket/accept/recv/...);
 *   - the epoll event loop of main.c is emulated with WSAPoll;
 *   - BCryptGenRandom replaces /dev/urandom;
 *   - QueryPerformanceCounter / FILETIME replace clock_gettime.
 */
#ifndef WARPW_OSCOMPAT_H
#define WARPW_OSCOMPAT_H

#ifdef _WIN32

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0600 /* WSAPoll */
#endif
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <process.h>
#include <time.h>
#include <stdlib.h>
#include <stdio.h>
#include <io.h>       /* declares CRT close/read/write before the macros below */
#include <sys/types.h>
#include <errno.h>
#include <string.h>
#include <stdint.h>

/* errno-like codes used by warpw (mingw errno.h provides the values) */
#ifndef EWOULDBLOCK
#define EWOULDBLOCK EAGAIN
#endif

/* ---- sockets ---- */
#define close          x_close
#define shutdown       x_shutdown
#define accept         x_accept
#define recvfrom       x_recvfrom
#define recv           x_recv
#define send           x_send
#define sendto         x_sendto
#define x_nonblock     x_nonblock

int   x_close(SOCKET s);
int   x_shutdown(SOCKET s, int how);
int   x_accept(int fd, struct sockaddr *sa, socklen_t *sl);
ssize_t x_recvfrom(int fd, void *buf, size_t len, int flags,
                   struct sockaddr *sa, socklen_t *sl);
ssize_t x_recv(int fd, void *buf, size_t len, int flags);
ssize_t x_send(int fd, const void *buf, size_t len, int flags);
ssize_t x_sendto(int fd, const void *buf, size_t len, int flags,
                 const struct sockaddr *sa, socklen_t sl);
int   x_nonblock(int fd);
#ifndef SHUT_WR
#define SHUT_WR SD_SEND
#endif
#define x_socket_invalid(s) ((s) == INVALID_SOCKET)

ssize_t x_read(int fd, void *buf, size_t len);
ssize_t x_write(int fd, const void *buf, size_t len);
#define read  x_read
#define write x_write

/* ---- event loop (epoll emulation over WSAPoll) ---- */
#define EPOLLIN    0x001u
#define EPOLLOUT   0x004u
#define EPOLLERR   0x008u
#define EPOLLHUP   0x010u
#define EPOLL_CTL_ADD 1
#define EPOLL_CTL_DEL 2
#define EPOLL_CTL_MOD 3

struct epoll_event {
    uint32_t events;
    union {
        void    *ptr;
        uint64_t u64;
    } data;
};

int      x_epoll_create(int size);
int      x_epoll_ctl(int epfd, int op, int fd, struct epoll_event *ev);
int      x_epoll_wait(int epfd, struct epoll_event *evs, int maxevents, int timeout);
int      x_epoll_close(int epfd);
#define epoll_create x_epoll_create
#define epoll_ctl    x_epoll_ctl
#define epoll_wait   x_epoll_wait

/* ---- system ---- */
#ifndef _TIMESPEC_DEFINED
struct timespec { time_t tv_sec; long tv_nsec; };
#define _TIMESPEC_DEFINED
#endif
#ifndef CLOCK_MONOTONIC
#define CLOCK_MONOTONIC 1
#endif
#ifndef CLOCK_REALTIME
#define CLOCK_REALTIME 2
#endif
int x_clock_gettime(int clk, struct timespec *ts);
#define clock_gettime x_clock_gettime

#define getpid _getpid
#define inet_pton x_inet_pton
#define inet_ntop x_inet_ntop
int   x_inet_pton(int af, const char *src, void *dst);
const char *x_inet_ntop(int af, const void *src, char *dst, size_t size);

void  x_os_random(void *buf, size_t len);   /* replaces /dev/urandom */
struct tm *x_localtime_r(const time_t *t, struct tm *out);
#define localtime_r x_localtime_r

/* current working directory / directory of the executable (config path
 * fallback and diagnostics); 0 = ok */
int  x_cwd(char *buf, size_t cap);
int  x_exedir(char *buf, size_t cap);

int  x_winsock_init(void);   /* WSAStartup, call once at startup */

#else /* POSIX: nothing to map, use the native APIs */

#include <sys/socket.h>
#include <sys/epoll.h>
#include <unistd.h>
#include <fcntl.h>
#include <string.h>
#include <time.h>

static inline int x_nonblock(int fd)
{
    int fl = fcntl(fd, F_GETFL, 0);
    return fcntl(fd, F_SETFL, fl | O_NONBLOCK);
}
static inline int x_accept(int fd, struct sockaddr *sa, socklen_t *sl)
{
    return accept(fd, sa, sl);
}
static inline int x_cwd(char *buf, size_t cap)
{
    return getcwd(buf, cap) ? 0 : -1;
}
static inline int x_exedir(char *buf, size_t cap)
{
    ssize_t n = readlink("/proc/self/exe", buf, cap - 1);
    if (n <= 0) return -1;
    buf[n] = 0;
    char *sl = strrchr(buf, '/');
    if (!sl) return -1;
    if (sl == buf) { buf[1] = 0; return 0; }  /* "/" */
    *sl = 0;
    return 0;
}
static inline int x_epoll_close(int fd) { return close(fd); }
static inline int x_winsock_init(void) { return 0; }
static inline ssize_t x_read(int fd, void *buf, size_t len)
{
    return read(fd, buf, len);
}
static inline ssize_t x_write(int fd, const void *buf, size_t len)
{
    return write(fd, buf, len);
}
#define x_socket_invalid(s) ((s) < 0)

#endif

#endif /* WARPW_OSCOMPAT_H */
