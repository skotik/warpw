/* lwipopts.h - lwIP 2.1.2 configuration for warpw (NO_SYS, single-threaded
 * epoll, static memory). Platform: Linux 2.6.x, armv7 soft-float, musl. */
#ifndef WARPW_LWIPOPTS_H
#define WARPW_LWIPOPTS_H

#define NO_SYS                  1
#define SYS_LIGHTWEIGHT_PROT    0
#define LWIP_SOCKET             0
#define LWIP_NETCONN            0
#define LWIP_NETIF_API          0

/* dual-stack: IPv4 + IPv6 inside the tunnel */
#define LWIP_IPV4               1
#define LWIP_IPV6               1
#define LWIP_IPV6_FRAG          0
#define LWIP_IPV6_REASS         0
#define LWIP_ND6_QUEUEING       0
#define LWIP_ICMP6              1

#define LWIP_TCP                1
#define LWIP_UDP                1
#define LWIP_DNS                1
#define LWIP_ICMP               1
#define LWIP_IGMP               0
#define LWIP_AUTOIP             0
#define LWIP_DHCP               0
#define LWIP_ARP                0
#define LWIP_RAW                0

/* Static memory (no malloc at runtime) */
#ifndef WARPW_MAX_SESSIONS
#define WARPW_MAX_SESSIONS      64
#endif
#define MEM_LIBC_MALLOC         0
#define MEMP_MEM_MALLOC         0
#define MEM_ALIGNMENT           4
#define MEM_SIZE                (64 * 1024)

#define MEMP_NUM_TCP_PCB        (WARPW_MAX_SESSIONS + 24)
#define MEMP_NUM_TCP_PCB_LISTEN 4
#define MEMP_NUM_TCP_PCB_TIME_WAIT 32
#define MEMP_NUM_TCP_SEG        1024
#define MEMP_NUM_PBUF           256
#define MEMP_NUM_UDP_PCB        8
#define MEMP_NUM_NETBUF         0
#define MEMP_NUM_NETCONN        0
#define MEMP_NUM_SYS_TIMEOUT    48   /* HE dual-resolve grace timers included */
#define MEMP_NUM_FRAG_PBUFS     0

#define PBUF_POOL_SIZE          192
#define PBUF_POOL_BUFSIZE       1600

/* TCP settings for a tunnel MTU of 1280 (MSS = 1240).
 * Window scaling is ON: TCP_WND (64 KB) is the total receive buffer, the
 * 16-bit window field announces TCP_WND >> TCP_RCV_SCALE (= 16 KB).
 * Without scaling the old 2480-byte window capped every connection at
 * ~window/RTT (a few hundred kbit/s - video streaming barely worked).
 * session.c queues the pbufs delivered by tcp_recv and credits
 * tcp_recved() only when a chain moves into the client staging buffer,
 * so the pending queue is bounded by this window. */
#ifdef TCP_MSS
#undef TCP_MSS /* conflicts with <netinet/tcp.h> */
#endif
#define TCP_MSS                 1240
#define LWIP_WND_SCALE          1
#define TCP_RCV_SCALE           2
/* 64 KB minus one: the session rx queue is bounded by the window and pbuf
 * tot_len is 16-bit - a queue of exactly 65536 bytes wraps tot_len to 0 and
 * silently strands the connection (queued chain freed, window never
 * re-credited). 65535 keeps tot_len representable. */
#define TCP_WND                 (64 * 1024 - 1)
#define TCP_SND_BUF             (32 * 1024)
#define TCP_SND_QUEUELEN        (2 * (TCP_SND_BUF / TCP_MSS) + 8)
#define TCP_QUEUE_OOSEQ         0
#define TCP_LISTEN_BACKLOG      1
#define TCP_OVERSIZE_DISABLE    1
#define LWIP_TCP_KEEPALIVE      1
#define TCP_KEEPIDLE_DEFAULT    60000
#define TCP_KEEPINTVL_DEFAULT   10000
#define TCP_KEEPCNT_DEFAULT     3

/* DNS: resolved inside the tunnel (servers from [Interface] DNS, v4 + v6) */
#define DNS_TABLE_SIZE          16
#define DNS_MAX_NAME_LENGTH     256
#define DNS_MAX_SERVERS         4
#define LWIP_DNS_SECURE         (LWIP_DNS_SECURE_RAND_SRC_PORT)

/* IP fragment reassembly inside the tunnel is not needed (MSS <= MTU-40) */
#define IP_REASSEMBLY           0
#define IP_FRAG                 0

#ifndef LWIP_STATS
#define LWIP_STATS              0
#endif
#define LWIP_DEBUG              0

/* Byte order: use libc functions, not lwIP macros (conflict with arpa/inet.h) */
#define LWIP_DONT_PROVIDE_BYTEORDER_FUNCTIONS 1

/* Timings */
#define TCP_TMR_INTERVAL        250
#define IP_REASS_TMR_INTERVAL   1000
#define DNS_TMR_INTERVAL        1000

#endif /* WARPW_LWIPOPTS_H */
