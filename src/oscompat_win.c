/* Windows implementation of the compatibility layer in oscompat.h.
 * Compiled only for _WIN32 targets; the Linux build never sees this file. */
#define _CRT_RAND_S 1
#include "oscompat.h"

#ifdef _WIN32

/* ---- sockets ---- */

/* CRITICAL NOTE: oscompat.h maps the POSIX names onto the x_* wrappers
 * ("#define sendto x_sendto", object-like macros). The wrapper bodies below
 * MUST NOT use those names again - "sendto(...)" inside x_sendto would
 * recurse into itself forever (stack exhaustion on the first packet sent;
 * the same class of bug as the InetPtonA/inet_pton collision). Parentheses
 * do not help: object-like macros expand everywhere. Instead the mappings
 * are #undef'd for this translation unit only, so the bodies below call the
 * real winsock functions declared by winsock2.h (which was included before
 * the mapping was applied, so its declarations kept the original names). */
#undef close
#undef shutdown
#undef accept
#undef recvfrom
#undef recv
#undef send
#undef sendto
#undef read
#undef write
#undef inet_pton
#undef inet_ntop

static void sockerrno(void)
{
    int w = WSAGetLastError();
    switch (w) {
        case WSAEWOULDBLOCK:   errno = EWOULDBLOCK; break;
        case WSAEINPROGRESS:   errno = EINPROGRESS; break;
        case WSAEINTR:         errno = EINTR; break;
        case WSAEACCES:        errno = EACCES; break;
        case WSAEBADF:         errno = EBADF; break;
        case WSAEINVAL:        errno = EINVAL; break;
        case WSAEMFILE:        errno = EMFILE; break;
        case WSAENETDOWN:      errno = EIO; break;
        case WSAENETUNREACH:   errno = ENETUNREACH; break;
        case WSAENOTCONN:      errno = ENOTCONN; break;
        case WSAECONNRESET:    errno = ECONNRESET; break;
        case WSAECONNABORTED:  errno = ECONNABORTED; break;
        case WSAECONNREFUSED:  errno = ECONNREFUSED; break;
        case WSAETIMEDOUT:     errno = ETIMEDOUT; break;
        case WSAEADDRINUSE:    errno = EADDRINUSE; break;
        case WSAEADDRNOTAVAIL: errno = EADDRNOTAVAIL; break;
        default:               errno = EIO; break;
    }
}

int x_close(SOCKET s)
{
    if (closesocket(s) != 0) { sockerrno(); return -1; }
    return 0;
}

int x_shutdown(SOCKET s, int how)
{
    if (shutdown(s, how) != 0) { sockerrno(); return -1; }
    return 0;
}

int x_accept(int fd, struct sockaddr *sa, socklen_t *sl)
{
    SOCKET s = accept((SOCKET)fd, sa, (int *)sl);
    if (x_socket_invalid(s)) { sockerrno(); return -1; }
    return (int)s;
}

ssize_t x_recvfrom(int fd, void *buf, size_t len, int flags,
                   struct sockaddr *sa, socklen_t *sl)
{
    int r = recvfrom((SOCKET)fd, (char *)buf, (int)len, flags, sa, (int *)sl);
    if (r < 0) sockerrno();
    return (ssize_t)r;
}

ssize_t x_recv(int fd, void *buf, size_t len, int flags)
{
    int r = recv((SOCKET)fd, (char *)buf, (int)len, flags);
    if (r < 0) sockerrno();
    return (ssize_t)r;
}

ssize_t x_send(int fd, const void *buf, size_t len, int flags)
{
    int r = send((SOCKET)fd, (const char *)buf, (int)len, flags);
    if (r < 0) sockerrno();
    return (ssize_t)r;
}

ssize_t x_sendto(int fd, const void *buf, size_t len, int flags,
                 const struct sockaddr *sa, socklen_t sl)
{
    int r = sendto((SOCKET)fd, (const char *)buf, (int)len, flags, sa, (int)sl);
    if (r < 0) sockerrno();
    return (ssize_t)r;
}

ssize_t x_read(int fd, void *buf, size_t len)
{
    int r = recv((SOCKET)fd, (char *)buf, (int)len, 0);
    if (r < 0) sockerrno();
    return (ssize_t)r;
}

ssize_t x_write(int fd, const void *buf, size_t len)
{
    int r = send((SOCKET)fd, (const char *)buf, (int)len, 0);
    if (r < 0) sockerrno();
    return (ssize_t)r;
}

int x_nonblock(int fd)
{
    u_long mode = 1;
    if (ioctlsocket((SOCKET)fd, FIONBIO, &mode) != 0) { sockerrno(); return -1; }
    return 0;
}

/* ---- event loop: single poll set emulating epoll over WSAPoll ---- */

/* WSAPoll is not declared by the mingw-w64 headers; resolve it dynamically */
typedef struct x_pollfd {
    SOCKET fd;
    short  events;
    short  revents;
} x_pollfd_t;
#define X_POLLIN   0x0300
#define X_POLLOUT  0x0010
#define X_POLLERR  0x0001
#define X_POLLHUP  0x0002

struct poll_slot {
    int      used;
    SOCKET   fd;
    uint32_t events;    /* subscribed */
    uint32_t revents;   /* latched by wait */
    uint64_t data;
};

static struct poll_slot g_slots[128];
static int g_epfd_open = 0;

static int wsapoll_call(x_pollfd_t *pfd, unsigned long n, int timeout)
{
    typedef int (WINAPI *wsapoll_fn)(x_pollfd_t *, unsigned long, int);
    static wsapoll_fn fn = NULL;
    if (!fn) {
        HMODULE w = GetModuleHandleA("ws2_32.dll");
        if (!w) return -1;
        fn = (wsapoll_fn)(void *)GetProcAddress(w, "WSAPoll");
        if (!fn) return -1;
    }
    return fn(pfd, n, timeout);
}

int x_epoll_create(int size)
{
    (void)size;
    if (g_epfd_open) return -1;
    memset(g_slots, 0, sizeof(g_slots));
    g_epfd_open = 1;
    return 0x7E70; /* magic handle of the single poll set */
}

int x_epoll_ctl(int epfd, int op, int fd, struct epoll_event *ev)
{
    if (!g_epfd_open || epfd != 0x7E70) return -1;
    int slot = -1;
    for (unsigned i = 0; i < sizeof(g_slots) / sizeof(g_slots[0]); i++) {
        if (g_slots[i].used && g_slots[i].fd == (SOCKET)fd) { slot = (int)i; break; }
        if (slot < 0 && !g_slots[i].used) slot = (int)i;
    }
    if (slot < 0) return -1;

    switch (op) {
        case EPOLL_CTL_ADD:
            if (g_slots[slot].used) return -1;
            g_slots[slot].used = 1;
            g_slots[slot].fd = (SOCKET)fd;
            g_slots[slot].events = ev ? ev->events : 0;
            g_slots[slot].data = ev ? ev->data.u64 : 0;
            g_slots[slot].revents = 0;
            return 0;
        case EPOLL_CTL_DEL:
            if (!g_slots[slot].used || g_slots[slot].fd != (SOCKET)fd) return -1;
            memset(&g_slots[slot], 0, sizeof(g_slots[slot]));
            return 0;
        case EPOLL_CTL_MOD:
            if (!g_slots[slot].used || g_slots[slot].fd != (SOCKET)fd) return -1;
            g_slots[slot].events = ev ? ev->events : 0;
            g_slots[slot].data = ev ? ev->data.u64 : 0;
            g_slots[slot].revents = 0;
            return 0;
        default:
            return -1;
    }
}

int x_epoll_wait(int epfd, struct epoll_event *evs, int maxevents, int timeout)
{
    if (!g_epfd_open || epfd != 0x7E70 || maxevents < 1) return -1;

    x_pollfd_t pfd[sizeof(g_slots) / sizeof(g_slots[0])];
    int n = 0;
    for (unsigned i = 0; i < sizeof(g_slots) / sizeof(g_slots[0]); i++) {
        if (!g_slots[i].used || !g_slots[i].events) continue;
        pfd[n].fd = g_slots[i].fd;
        pfd[n].events = (short)((g_slots[i].events & EPOLLIN ? X_POLLIN : 0) |
                                (g_slots[i].events & EPOLLOUT ? X_POLLOUT : 0));
        pfd[n].revents = 0;
        n++;
    }
    if (n == 0) {
        Sleep(timeout > 0 ? (DWORD)timeout : INFINITE);
        return 0;
    }

    int r = wsapoll_call(pfd, (unsigned long)n, timeout);
    if (r < 0) { sockerrno(); return -1; }
    if (r == 0) return 0;

    int out = 0;
    for (int i = 0; i < n && out < maxevents; i++) {
        if (!pfd[i].revents) continue;
        for (unsigned j = 0; j < sizeof(g_slots) / sizeof(g_slots[0]); j++) {
            if (g_slots[j].used && g_slots[j].fd == pfd[i].fd) {
                uint32_t e = 0;
                if (pfd[i].revents & X_POLLERR) e |= EPOLLERR;
                if (pfd[i].revents & X_POLLHUP) e |= EPOLLHUP;
                if (pfd[i].revents & X_POLLIN)  e |= EPOLLIN;
                if (pfd[i].revents & X_POLLOUT) e |= EPOLLOUT;
                if (e) {
                    evs[out].events = e;
                    evs[out].data.u64 = g_slots[j].data;
                    out++;
                }
                break;
            }
        }
    }
    return out;
}

int x_epoll_close(int epfd)
{
    if (!g_epfd_open || epfd != 0x7E70) return -1;
    memset(g_slots, 0, sizeof(g_slots));
    g_epfd_open = 0;
    return 0;
}

/* ---- system ---- */

int x_clock_gettime(int clk, struct timespec *ts)
{
    if (!ts) return -1;
    if (clk == CLOCK_MONOTONIC) {
        static LARGE_INTEGER freq = { 0, 0 };
        LARGE_INTEGER c;
        if (!freq.QuadPart) QueryPerformanceFrequency(&freq);
        QueryPerformanceCounter(&c);
        ts->tv_sec = (time_t)(c.QuadPart / freq.QuadPart);
        ts->tv_nsec = (long)(((c.QuadPart % freq.QuadPart) * 1000000000LL) / freq.QuadPart);
        return 0;
    }
    FILETIME ft;
    ULARGE_INTEGER u;
    GetSystemTimeAsFileTime(&ft);
    u.LowPart = ft.dwLowDateTime;
    u.HighPart = ft.dwHighDateTime;
    /* FILETIME is 100 ns units since 1601-01-01 */
    ULONGLONG t100 = u.QuadPart - 116444736000000000ULL;
    ts->tv_sec = (time_t)(t100 / 10000000ULL);
    ts->tv_nsec = (long)((t100 % 10000000ULL) * 100ULL);
    return 0;
}

/* mingw's ws2tcpip.h maps InetPtonA/InetNtopA onto the POSIX names
 * inet_pton/inet_ntop ("#define InetPtonA inet_pton" - the same Vista+ API).
 * Combined with oscompat.h's "inet_pton -> x_inet_pton" mapping this used to
 * fold the two function bodies below into an infinite self-recursion (a
 * single jump-to-self): the first inet_pton call during startup spun at 100%
 * CPU forever, so the process hung right after the banner with no errors.
 * The functions are resolved dynamically: the mingw ws2_32 import library
 * does not export them, and the string form is immune to the header macros. */
#undef InetPtonA
#undef InetNtopA

int x_inet_pton(int af, const char *src, void *dst)
{
    typedef INT (WINAPI *ipton_fn)(INT, LPCSTR, PVOID);
    static ipton_fn fn = NULL;
    if (!fn) {
        HMODULE w = GetModuleHandleA("ws2_32.dll");
        if (w) {
            /* real Windows exports InetPtonA; some implementations (wine)
             * only export the POSIX alias inet_pton - same prototype */
            fn = (ipton_fn)(void *)GetProcAddress(w, "InetPtonA");
            if (!fn)
                fn = (ipton_fn)(void *)GetProcAddress(w, "inet_pton");
        }
    }
    /* no inet_pton API on this platform (pre-Vista): report a parse failure */
    return fn ? (int)fn(af, src, dst) : 0;
}

const char *x_inet_ntop(int af, const void *src, char *dst, size_t size)
{
    typedef LPCSTR (WINAPI *intop_fn)(INT, LPCVOID, LPSTR, size_t);
    static intop_fn fn = NULL;
    if (!fn) {
        HMODULE w = GetModuleHandleA("ws2_32.dll");
        if (w) {
            fn = (intop_fn)(void *)GetProcAddress(w, "InetNtopA");
            if (!fn)
                fn = (intop_fn)(void *)GetProcAddress(w, "inet_ntop");
        }
    }
    return fn ? fn(af, src, dst, size) : NULL;
}

/* BCryptGenRandom is the documented replacement for /dev/urandom.
 * Resolved dynamically, so no bcrypt import library is needed. */
void x_os_random(void *buf, size_t len)
{
    uint8_t *p = (uint8_t *)buf;
    if (len == 0) return;
    typedef LONG (WINAPI *bcrypt_gen_fn)(void *, unsigned char *, unsigned long, unsigned long);
    bcrypt_gen_fn fn = NULL;
    /* LoadLibrary (not GetModuleHandle): bcrypt.dll is not necessarily
     * mapped into the process yet, and the rand_s fallback below turned
     * out to be the only path on some systems */
    HMODULE b = LoadLibraryA("bcrypt.dll");
    if (b) fn = (bcrypt_gen_fn)(void *)GetProcAddress(b, "BCryptGenRandom");
    if (fn && fn(NULL, p, (unsigned long)len, 2 /* BCRYPT_USE_SYSTEM_PREFERRED_RNG */) == 0)
        return;
    /* fallback: rand_s (cryptographically secure on Windows) */
    for (size_t i = 0; i < len; i += 4) {
        unsigned int v = 0;
        rand_s(&v);
        for (int k = 0; k < 4 && i + (size_t)k < len; k++)
            p[i + k] = (uint8_t)(v >> (8 * k));
    }
}

struct tm *x_localtime_r(const time_t *t, struct tm *out)
{
    /* single-threaded application - localtime() is safe here */
    struct tm *p = localtime(t);
    if (p && out) *out = *p;
    return p ? out : NULL;
}

/* ---- config path helpers ---- */

int x_cwd(char *buf, size_t cap)
{
    DWORD n = GetCurrentDirectoryA((DWORD)cap, buf);
    if (n == 0 || (size_t)n >= cap) return -1;
    return 0;
}

int x_exedir(char *buf, size_t cap)
{
    char exe[1024];
    DWORD n = GetModuleFileNameA(NULL, exe, (DWORD)sizeof(exe));
    if (n == 0 || n >= sizeof(exe)) return -1;
    char *sl = strrchr(exe, '\\');
    char *sl2 = strrchr(exe, '/');
    if (sl2 > sl) sl = sl2;
    if (!sl) return -1;
    size_t dlen = (size_t)(sl - exe);
    if (dlen == 0 || dlen >= cap) return -1;
    memcpy(buf, exe, dlen);
    buf[dlen] = 0;
    return 0;
}

int x_winsock_init(void)
{
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return -1;
    return 0;
}

#endif /* _WIN32 */
