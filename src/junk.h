/* AWG junk packets: Jc packets of random length [Jmin..Jmax] + templates I1..I5 */
#ifndef WARPW_JUNK_H
#define WARPW_JUNK_H

#include "config.h"
#include <stdint.h>

/* Send obfuscation before a handshake initiation to ip:port via fd. */
void junk_send_before_handshake(int fd, const struct warpw_cfg *cfg,
                                const char *ip, uint16_t port);

#endif
