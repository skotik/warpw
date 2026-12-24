/* AmneziaWG v3 wire-format support (compatible with wireproxy-awg /
 * amneziawg-go v3): header value ranges (H1..H4), random prefix paddings
 * (S1..S4), optional header protection (ChaCha20 keystream over the packet
 * header/message using the first 12 prefix bytes as the nonce).
 *
 * Wire layout produced by the reference implementation:
 *   handshake:  [S_n random bytes][message][optional random trailers]
 *   data:       [S4 random bytes][16-byte header][ciphertext+tag]
 *   junk/signature packets precede the handshake initiation (see junk.c).
 * With H1..H4 unset the defaults are the plain WireGuard types (1, 2, 3, 4)
 * and with S1..S4 unset the paddings are zero, i.e. plain WireGuard wire
 * format. */
#ifndef WARPW_AWG_H
#define WARPW_AWG_H

#include <stddef.h>
#include <stdint.h>

#include "config.h"

#define AWG_MSG_INITIATION  148
#define AWG_MSG_RESPONSE    92
#define AWG_MSG_COOKIE      64
#define AWG_MSG_TRANSPORT   32   /* header (16) + poly1305 tag (16) */
#define AWG_NONCE_SIZE      12   /* header protection nonce size */

/* Runtime parameters shared with the patched wireguard layer */
struct awg_params {
    struct awg_range h[4];   /* header value ranges, index 0 = H1 */
    int s_pad[4];            /* prefix paddings S1..S4 */
    uint8_t hpk[32];         /* header protection key (raw) */
    int hpk_set;
};

extern struct awg_params g_awg;

/* Session timing overrides (seconds); 0 = keep the WireGuard defaults */
extern uint32_t warpw_rekey_after_time;   /* default 120 */
extern uint32_t warpw_reject_after_time;  /* default 180 */

/* Fill the runtime parameters from a parsed config */
void awg_init(const struct warpw_cfg *cfg);

/* Canonical WireGuard type (1..4) for an on-wire 4-byte little-endian header
 * value, or 0 when the value is not in any configured range. */
int awg_type_of(uint32_t header_le);

/* Random header value from the range configured for the canonical type,
 * as little-endian bytes (goes into type+reserved of the message). */
void awg_put_header(void *msg, int canonical_type);

/* Wrap an outgoing WG message: prepend the S_n random prefix and apply the
 * header protection keystream when configured. out must have room for
 * msglen + s_pad[type-1]. Returns the total length or 0. */
size_t awg_wrap_tx(uint8_t *out, size_t outcap,
                   const uint8_t *msg, size_t msglen, int type);

/* Classify an incoming datagram and normalize it: strip the prefix padding,
 * remove the header protection and truncate handshake messages to their
 * exact size (random trailers are ignored). Returns the canonical type
 * (1..4) or 0 when the datagram does not match (junk, unknown). */
int awg_classify_rx(const uint8_t *pkt, size_t len,
                    uint8_t *out, size_t outcap, size_t *outlen);

#endif
