/* arch/sys_arch.h - NO_SYS build: minimal types, timers run through
 * sys_check_timeouts() in the main event loop */
#ifndef WARPW_SYS_ARCH_H
#define WARPW_SYS_ARCH_H

#include "lwip/arch.h"

/* NO_SYS: no mutexes/semaphores needed */
#define sys_init()              do { } while (0)
#define sys_jiffies()           sys_now()

#endif /* WARPW_SYS_ARCH_H */
