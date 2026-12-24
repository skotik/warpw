# Patches to wireguard-lwip

Minimal, clearly marked patches to the vendored libraries (original files are
kept next to the patched ones where applicable, e.g. `wireguardif.c.orig`).
Everything is gated behind two compile flags so a plain upstream build stays
untouched:

- `WARPW_UDP_HOOK=1` - route WG packets through the userspace UDP socket;
- `WARPW_AWG_HOOK=1` - AmneziaWG v3 wire-format support.

## wireguardif.c

1. `wireguardif_peer_output()` - all outgoing WG packets to the peer
   (`udp_sendto(device->udp_pcb, ...)` -> `warpw_hook_output(netif, q, &peer->ip, peer->port)`).
   Inside `warpw_hook_output` (warpw `src/tunnel.c`) the AWG v3 wire format is
   applied (prefix padding `S1..S4`, header protection keystream) and junk +
   signature packets (`I1..I5` first, then `Jc` x rand[`Jmin`..`Jmax`], then
   the handshake initiation - same order as the reference implementation) are
   sent before every handshake initiation.
2. `wireguardif_device_output()` - the same for cookie replies.
3. `wireguardif_network_rx()` made non-static, called by warpw directly:
   warpw reads the UDP socket itself, normalizes the incoming datagram
   (strips the prefix padding, removes the header protection, cuts random
   trailers off handshake messages) and feeds the message to the library.
4. `wireguardif_output_ip6()` (new, `#if LWIP_IPV6`) - IPv6 output handler
   assigned to `netif->output_ip6`. This build always uses a single peer, so
   encapsulated IPv6 packets are sent to the first valid peer without the
   IPv4-only allowed-ip lookup.
5. Dual-stack fixes (`#if LWIP_IPV4 && LWIP_IPV6`): `ip4_addr_netcmp` with
   explicit `ip_2_ip4()` where lwIP's `ip_addr_netcmp` leaves the mask
   argument unwrapped, `ip_addr_set_any(0, ...)` in `wireguardif_peer_init`,
   and `ip_2_ip4(addr)` in the cookie reply path.
6. Transport data header (with `WARPW_AWG_HOOK`): the 4-byte header value is
   picked randomly from the `H4` range (`awg_put_header()`), like the
   reference implementation.

## wireguard.c (with `WARPW_AWG_HOOK`)

7. `wireguard_get_message_type()` - the message type is detected by matching
   the 4-byte little-endian header value against the configured `H1..H4`
   ranges (instead of fixed bytes 1..4 + three zero bytes). Defaults are the
   plain WireGuard types (1, 2, 3, 4), so behavior is unchanged without
   AWG keys.
8. `wireguard_create_handshake_initiation()` / `..._response()` /
   `wireguard_create_cookie_reply()` - the header value is written from the
   corresponding `H1..H3` range before the cookie MACs are calculated.
9. Session timings: `REKEY_AFTER_TIME` / `REJECT_AFTER_TIME` become runtime
   values (`warpw_rekey_after_time`, `warpw_reject_after_time`) so the config
   ranges `RekeyAfterTime` / `RejectAfterTime` can be honored.

## wireguard.h

10. The two timing macros above are switched to the runtime values when
    `WARPW_AWG_HOOK` is defined.

## New warpw modules (not patches, listed for completeness)

- `src/awg.c` / `src/awg.h` - AWG v3 wire format: header value ranges,
  prefix paddings, header protection (compact RFC 7539 ChaCha20 keystream,
  nonce = first 12 prefix bytes), TX wrap and RX classify/normalize.
- `src/junk.c` - signature packets `I1..I5` (templates `<b 0x..>`, `<r N>`,
  `<t>`, `<rc N>`, `<rd N>`, `<dz N>`; `<d>`/`<ds>` produce no bytes for
  signature packets, like the reference) sent before the `Jc` junk packets.
- `src/oscompat.h` / `src/oscompat_win.c` - Windows port layer (Winsock
  remapping, WSAPoll-based epoll emulation, BCryptGenRandom); compiled only
  for `_WIN32` targets, the Linux build sees nothing extra.

## 1.3.1 additions

11. `wireguardif_process_data_message()` - inbound IPv6 cryptokey routing is
    implemented: the plaintext packet source is matched against the peer's
    IPv6 `allowed_source_ips` entries (`ip6_prefix_match()` helper, lwIP
    2.1.2 has no masked `ip6_addr_netcmp`). Previously the code contained a
    `TODO ... drop everything until support is added` branch that silently
    dropped every decrypted IPv6 packet, so IPv6 connections always timed
    out even with a healthy tunnel.
12. `wireguardif_peer_add_allowed_ip()` (new, public) - registers an extra
    allowed ip/mask for a peer; the family follows the `ip_addr_t` type.
    warpw uses it to register `::/0` next to the `0.0.0.0/0` entry
    (dual-stack `AllowedIPs`). `WIREGUARD_MAX_SRC_IPS` is 2, exactly enough.
13. Server liveness detection in `wireguardif_tmr()` (with
    `WARPW_UDP_HOOK`): while a handshake initiation is pending
    (`peer->handshake.valid && initiator`, new `hb_pending_since` field in
    `struct wireguard_peer`), a timer window of `3 x REKEY_TIMEOUT` (15 s)
    reports the endpoint as unreachable through `warpw_server_unreachable()`
    (implemented in warpw `src/tunnel.c`, feeds the `[fallback]` counter).
    The same hook reports the `should_reset_peer()` case (all sessions
    destroyed after `Reject-After-Time * 3` of silence) as `session reset`.
14. `wireguardif_disconnect()` additionally wipes the pending handshake
    state and clears `hb_pending_since`, so an endpoint switch starts the
    liveness window from scratch.

## 1.5.0 additions

15. `wireguardif_tmr()` - tunnel connect/reconnect logging: on the rising
    edge of a valid WG session (`curr_keypair` or `prev_keypair` valid) the
    new hook `warpw_tunnel_established()` is called (implemented in warpw
    `src/tunnel.c`, logs at info level).

## lwip dns.c

Two small helper functions added at the end of `dns.c` (gated behind
`WARPW_UDP_HOOK`, documented in the source):

- `warpw_dns_forget(name, addrtype)` - drops matching `DNS_STATE_DONE`
  entries from the lwIP resolver table, so the next `dns_gethostbyname*()`
  call goes to the network. Used by the `[fallback]` `dnsname` liveness
  probe, which must never be answered from a cache.
- `warpw_dns_name_ttl(name, addrtype)` - remaining TTL (seconds) of a
  matching table entry (lwIP decrements it once per second). Lets the
  warpw-level DNS cache honor the real TTL from the reply.
