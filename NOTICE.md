# NOTICE

warpw includes and builds against the following third-party components.

| Component | Location | License |
| --- | --- | --- |
| lwIP 2.1.2 (lightweight TCP/IP stack) | `third_party/lwip` | BSD-3-Clause (`third_party/lwip/COPYING`) |
| wireguard-lwip (WireGuard protocol over lwIP), by Daniel Hope / Floorsense | `third_party/wireguard-lwip` | BSD-3-Clause (`third_party/wireguard-lwip/LICENSE`) |
| Curve25519 reference implementation (in wireguard-lwip crypto) | `third_party/wireguard-lwip/src/crypto/refc/x25519.c` | see `third_party/wireguard-lwip/src/crypto/refc/x25519-license.txt` |
| poly1305-donna (in wireguard-lwip crypto) | `third_party/wireguard-lwip/src/crypto/refc/poly1305-donna.c` | public domain (donna) |
| blake2s reference implementation (in wireguard-lwip crypto) | `third_party/wireguard-lwip/src/crypto/refc/blake2s.c` | CC0 / public domain dedication |

## Protocol compatibility

The AmneziaWG v3 wire-format support in warpw (`src/awg.c`: `S1..S4`
paddings, `H1..H4` header value ranges, header protection keystream,
junk/signature packet ordering) was written from scratch in C following the
behavior of the reference implementation
[amneziawg-go](https://github.com/amnezia-vpn/amneziawg-go) (MIT license),
which is used by wireproxy-awg. No amneziawg-go code is copied into this
repository; this notice credits the project as the protocol reference.

## Modifications

`third_party/wireguard-lwip/src/wireguardif.c`, `wireguard.c` and
`wireguard.h` carry small warpw-specific patches guarded by
`#ifdef WARPW_UDP_HOOK` and `#ifdef WARPW_AWG_HOOK` (userspace UDP output
hook, junk/signature packet injection before handshake initiations, IPv6
output handler, dual-stack fixes, header range handling, runtime session
timings). The unmodified upstream file is preserved as
`third_party/wireguard-lwip/src/wireguardif.c.orig`. The patches are
documented in [PATCHES.md](PATCHES.md).

The WireGuard protocol name is a registered trademark of Jason A. Donenfeld;
warpw is an independent implementation of the WireGuard protocol for
userspace lwIP environments and is not affiliated with or endorsed by the
WireGuard project.
