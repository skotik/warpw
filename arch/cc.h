/* arch/cc.h - basic types and lwIP hooks for warpw */
#ifndef WARPW_CC_H
#define WARPW_CC_H

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint8_t   u8_t;
typedef int8_t    s8_t;
typedef uint16_t  u16_t;
typedef int16_t   s16_t;
typedef uint32_t  u32_t;
typedef int32_t   s32_t;
typedef uintptr_t mem_ptr_t;

typedef u32_t sys_prot_t;

#define U16_F "hu"
#define S16_F "d"
#define X16_F "hx"
#define U32_F "u"
#define S32_F "d"
#define X32_F "x"
#define SZT_F "zu"

#ifndef BYTE_ORDER
#define BYTE_ORDER LITTLE_ENDIAN
#endif
#ifndef LITTLE_ENDIAN
#define LITTLE_ENDIAN 1234
#endif
#ifndef BIG_ENDIAN
#define BIG_ENDIAN 4321
#endif

#define LWIP_RAND() warpw_lwip_rand()
u32_t warpw_lwip_rand(void);

#define PACK_STRUCT_BEGIN
#define PACK_STRUCT_STRUCT __attribute__((packed))
#define PACK_STRUCT_END

/* LWIP_DEBUG=0 - lwIP debug output compiled out entirely */
#define LWIP_PLATFORM_DIAG(x)   do { } while (0)
/* Recoverable lwIP errors (LWIP_ERROR): print to stderr and run the caller's
 * handler. Every LWIP_ERROR site in lwIP passes a recovery handler, so the
 * condition is survivable by design; aborting the whole proxy on one took
 * the daemon down in the field ("tcp_poll: invalid pcb" at tcp.c:2109).
 * Defining LWIP_ERROR here skips debug.h's own definition, which maps
 * LWIP_ERROR to the aborting LWIP_PLATFORM_ASSERT. Only LWIP_ASSERT (real
 * invariant violations) still aborts. */
#define LWIP_ERROR(message, expression, handler) do { \
    if (!(expression)) { \
        fprintf(stderr, "lwIP error: %s:%d: %s\n", __FILE__, __LINE__, (char *)(message)); \
        handler; \
    } } while (0)
#define LWIP_PLATFORM_ASSERT(x) do { \
    fprintf(stderr, "lwIP assert: %s:%d: %s\n", __FILE__, __LINE__, (char *)(x)); \
    abort(); } while (0)

#endif /* WARPW_CC_H */
