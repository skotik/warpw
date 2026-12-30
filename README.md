# warpw

warpw is a lightweight userspace SOCKS4/4a/5 and HTTP proxy that routes TCP
connections through a WireGuard tunnel (for example Cloudflare WARP) **without
a TUN device and without root**. It runs its own network stack in userland and
listens on regular TCP ports, so it works on locked-down routers and embedded
Linux boards where a kernel WireGuard module or a TUN interface is not an
option.

Built for low-resource platforms: static binaries of roughly 250 KB, no
runtime malloc in steady state, a fixed-size session pool, and a single epoll
event loop.

## Features

- SOCKS4, SOCKS4a and SOCKS5 (no-auth) on one listener - the protocol is
  auto-detected by the first byte.
- HTTP proxy on a separate listener: `CONNECT` for HTTPS plus plain HTTP with
  absolute URIs.
- IPv4 and IPv6 targets inside the tunnel: SOCKS5 `ATYP=4`, HTTP
  `CONNECT [2001:db8::1]:443`, HTTP absolute URIs with a bare `[v6]` host
  (port defaults to 80), and AAAA lookups of hostnames (an IPv6 `Address`
  entry in the config is required). IPv6 datagrams are filtered against the
  peer's `::/0` allowed-ip entry, mirroring the config's `AllowedIPs`.
- DNS is resolved through the tunnel using the servers from the `[Interface]`
  `DNS` list (IPv4 and IPv6). `-n` logs every name being resolved.
- AWG v3 obfuscation (wireproxy-awg / amneziawg-go v3 compatible): junk
  packets `Jc`/`Jmin`/`Jmax`, signature packet templates `I1`..`I5`
  (`<b 0x..>`, `<r N>`, `<t>`, `<rc N>`, `<rd N>`, `<dz N>`), random prefix
  paddings `S1`..`S4`, header value ranges `H1`..`H4` (`a` or `a-b`),
  optional header protection (`HeaderProtectionKey`, RFC 7539 ChaCha20
  keystream), `PresharedKey`, and the timing ranges `KeepaliveTimeout`,
  `RekeyAfterTime`, `RejectAfterTime`.
- Endpoint fallback: `[fallback]` section - after `count` server-level
  failures within `time` minutes the next `ip:port` is taken from a probe
  report file (optionally only lines with a measured speed, `speed=1`).
  Counted events are WG server failures only: unanswered handshake
  initiations, session reset, hard UDP send errors, `-r` stall events and
  failed `dnsname` liveness probes. DNS resolution failures and per-site
  connect failures do NOT switch the endpoint. With `dnsname = <name>` in
  `[fallback]`, a real DNS query for that name is sent through the tunnel on
  the keepalive timer - WG keepalives get no answers from the server, so a
  DNS answer is the only cheap proof that the tunnel path still works; the
  keepalives themselves keep flowing to hold the NAT/route state.
- Small in-memory DNS cache (32 entries per name, LRU, real TTLs from the
  replies capped at 300 s): each entry holds both address families and is
  written whenever at least one family has an answer; a family that was
  queried and has no record is remembered briefly (negative cache), so
  single-family names do not trigger a doomed query for the other family
  on every connection. Repeated connects to the same sites proceed without
  re-querying the resolver and without waiting for DNS. The cached
  addresses are tried in a recorded order: Happy Eyeballs remembers the
  family that won the last connect race (IPv6 first until a winner is
  recorded), `-ipv 46`/`-ipv 64` keep the option-fixed order.
- Channel stability mode (`-r SEC`, no default): if a connection stops making
  progress for SEC seconds, the tunnel session is re-established on the same
  endpoint with a fresh UDP socket; each event also counts as a server
  failure for `[fallback]`, so repeated events switch to the next endpoint.
- Daemon mode (`-d`), logging to a file or syslog (`-l`, the file is reopened
  on SIGHUP), tunable tunnel MTU (`-m` / config `MTU`), log levels
  (`-x 0|1|2|3`; level 3 = trace with per-packet tunnel tx/rx records -
  handshakes, keepalives and rekeys stay in debug, session kills moved from
  info to debug, tunnel connect/reconnect moved from debug to info).
- Destination address family selection (`-ipv N`): `0` = auto (default),
  `4`/`6` restrict the family, `46`/`64` set a strict preference with
  fallback to the other family when the preferred one fails to resolve or
  connect. Auto is Happy Eyeballs (RFC 8305): A and AAAA are queried
  simultaneously, the connection to the recorded preferred family starts
  immediately, the other family joins 250 ms later if the first has not
  connected yet, and the first established connection wins (its family is
  remembered for the next connects). Literal addresses from the client
  (SOCKS ATYP=1/4, `CONNECT [v6]:port`) are always connected as requested.
- Speculative spare pool (`-spare [N]`, off by default): after a successful
  connect to a host, one extra connection to the same host:port is opened
  in advance and parked; the next request to the same host receives it
  already established (DNS and the tunnel handshake are skipped, saving a
  full round trip). N is the total cap across ALL hosts (default 2, hard
  max 4); unused spares close after 20 s; handover refreshes the pool with
  the next spare. Parked connections carry no staging buffers and keep
  their receive window uncredited, so memory stays minimal; endpoint
  switches abort the pool together with the sessions. Counters
  (created/reused/expired/failed) are logged at debug level with every
  pool event - a week of `-x 2` logging shows whether the pool pays off
  for your traffic before making it a habit.
- Windows builds (win32/win64): the POSIX calls are remapped through macros,
  nothing extra is compiled into the Linux binaries.

## How it works

```
curl/other client
   |  SOCKS4/4a/5 or HTTP
   v
warpw (userspace) -- lwIP TCP/IP stack --> WireGuard (wireguard-lwip) --> UDP socket
                                                                                      |
                                                                              endpoint ip:port
```

- [lwIP 2.1.2](https://github.com/lwip-tcpip/lwip) in `NO_SYS` mode provides
  the userspace TCP/IP stack (vendored under `third_party/lwip`).
- [wireguard-lwip](https://github.com/smartalock/wireguard-lwip) implements
  the WireGuard protocol on top of lwIP (vendored under
  `third_party/wireguard-lwip`, patched - see [PATCHES.md](PATCHES.md)).
- warpw itself: config parsing, SOCKS/HTTP front-end, session pool, junk
  packet obfuscation, endpoint fallback, channel stability mode, logging.

The UDP socket, the proxy listeners and all timers are served from a single
`epoll` event loop; lwIP timers are driven with
`sys_timeouts_sleeptime()`/`sys_check_timeouts()`.

## Configuration

warpw auto-detects the config format: wireproxy-style (`[Socks5]`/`[http]` +
`[Interface]`/`[Peer]`) and AmneziaWG-style (`[Interface]`/`[Peer]` with AWG
keys). AWG v3 keys (`S1..S4`, `H1..H4`, `I1..I5`, `HeaderProtectionKey`,
`PresharedKey`, `KeepaliveTimeout`, `RekeyAfterTime`, `RejectAfterTime`) are
applied exactly like the reference implementation; with none of them set the
wire format is plain WireGuard.

Wireproxy-style example (see `examples/wireproxy-style.conf`):

```ini
[Socks5]
BindAddress = 127.0.0.1:1080

[http]
BindAddress = 127.0.0.1:8080

[Interface]
Address = 172.16.0.2/32, 2001:db8::2/128
PrivateKey = <your private key>
DNS = 1.1.1.1, 8.8.8.8, 2606:4700:4700::1111
Jc = 6
Jmin = 10
Jmax = 50
I1 = <b 0x...signature...><r 23><b 0x...tail...><r 16>

[Peer]
PublicKey = <peer public key>
Endpoint = 203.0.113.1:2408
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25

[fallback]
time = 10
count = 5
file = warpscout-report.txt
speed = 1
dnsname = one.one.one.one
```

- `Address` may carry a second, IPv6 entry to enable IPv6 inside the tunnel.
- `[fallback]` is optional. When `count` WG server failures happen within
  `time` minutes, warpw switches to the next endpoint from `file`. A
  server failure means the tunnel itself stopped working: handshake
  initiations stay unanswered (checked every 15 s, 3 x 5 s retry window),
  the session was reset after Reject-After-Time of silence, UDP packets
  cannot be sent to the endpoint at all, or `-r` stall events repeat.
  A slow or broken website does not trigger the switch. Report lines look
  like:

```
192.0.2.10:2408   163ms   163ms   0%   12.7 Mbps   RU   FRA   Frankfurt-am-Main, DE
198.51.100.9:4500 125ms   120ms   0%   RU   DME   Moscow, RU
```

  With `speed=1` only lines that contain a measured speed are used (all lines
  are used if none of them has a speed).

  `dnsname = one.one.one.one` arms the liveness probe: on the keepalive timer
  (`KeepaliveTimeout` + 1 s offset) warpw sends a real DNS query for that name
  through the tunnel, bypassing both DNS caches. An answer means the tunnel
  path is fine (debug log); no answer counts as a server failure for the
  counter above, so a tunnel that silently stopped passing traffic still
  triggers the endpoint switch. Keepalives keep being sent - they keep the
  NAT/route state alive on the server.

## Command line

```
warpw [options] <config.conf>
  -x 0|1|2|3 log level: 0 errors, 1 info, 2 debug, 3 trace
             (trace = per-packet tunnel tx/rx records, debug =
             handshakes, keepalives, rekeys, session events)
  -d         run in background (daemon); console output suppressed
  -l PATH    write logs to PATH; use "-l syslog" to log via syslog
  -m N       tunnel MTU, overrides config (default 1280, max 1420)
  -r SEC     channel stability mode (no default): re-establish the
             tunnel session when a connection stops making progress
             for SEC seconds; each event also counts as a server
             failure for [fallback], so after several events within
             the window the next endpoint is used
  -ipv N     destination address family: 0 = auto (default),
             4 = IPv4 only, 6 = IPv6 only, 46 = IPv4 first with
             IPv6 fallback, 64 = IPv6 first with IPv4 fallback.
             Auto is Happy Eyeballs RFC 8305: query A and AAAA at
             the same time, connect over the family that won last
             time (IPv6 first), and also start the other family in
             parallel after 250 ms - first established connection wins
  -spare [N] experimental: keep up to N spare connections to recently
             used hosts (speculative pre-connect - the next request
             to the same host gets an already established connection
             and skips DNS+handshake). Global cap across ALL hosts;
             unused spares close after 20 s. N optional: default 2,
             hard max 4. Without the flag behavior is unchanged
  -n         log DNS names being resolved (debugging aid; with -n the
             "dns: resolving NAME" lines stay at info level and mark
             real resolver queries, i.e. cache misses; the result
             records are always debug)
  -h         this help
```

Notes:

- The MTU default of 1280 is conservative and works on networks with narrow
  path MTU; on a clean 1500-MTU uplink `MTU = 1420` (config) or `-m 1420`
  gives slightly better throughput.
- DNS servers listed in the config are logged at startup (`INF` level).
- Config path: a relative name is first resolved against the current working
  directory; on Windows it is also looked up next to the executable (covers
  launching from a shortcut or a console with a different working directory).
  If the config cannot be opened, the error message includes the current
  directory, e.g. `cannot open config 'WARPvW.conf' (current directory: ...)`,
  so a path mix-up is immediately visible.
- In daemon mode without `-l` nothing is printed at all.

## Building

The stack is plain C99 and builds with a single `make`. The default target
produces `bin/warpw-native`; `make debug` produces an ASan-instrumented
`bin/warpw-dbg`.

For cross builds the corresponding cross toolchains must be in `PATH`:

```
make armv7-soft      # arm-linux-gnueabi-gcc,      -march=armv7-a -mfloat-abi=soft
make armv7-hard      # arm-linux-gnueabihf-gcc
make armv6-soft      # arm-linux-gnueabi-gcc,      -march=armv6
make aarch64-linux   # aarch64-linux-gnu-gcc
make i686-linux      # i686-linux-gnu-gcc
make NAME=x86_64-linux CC=cc CFLAGS="-Os" LDFLAGS="-static"
```

The Windows targets default to mingw-w64 but the compiler can be overridden,
for example with zig (which bundles the mingw CRT):

```
make WINCC64="zig cc -target x86_64-windows-gnu" win64
make WINCC32="zig cc -target x86-windows-gnu" win32
```

**Important: do not build the ARM targets with `zig cc`.** Zig compiles its
bundled musl (memcpy and other string routines included) with a CPU baseline
that leaves floating-point/NEON instructions in the binary even for a
soft-float target. On ARMv7-A devices whose kernel does not expose
floating-point/NEON to userspace (several Broadcom SDK-based routers do not)
such a binary dies with `Illegal instruction` at the first string copy. The
disassembly of a zig-built armv7l binary contains ~2200 FP/NEON instructions,
while the GCC soft-float build contains none (`readelf -A` shows no FP/NEON
attributes either). Build ARM targets with a GCC soft-float toolchain as
shown above.

Binaries are statically linked by default; drop `-static` from `LDFLAGS` for
a dynamic build.

### musl / minimal routers

The program has no dependencies beyond libc and libm. For very old or minimal
platforms a static musl build works well - point the Makefile at your
`musl-gcc` wrapper:

```
make NAME=armv7-musl CC=musl-gcc \
     ARCH="-march=armv7-a -mfloat-abi=soft -mtune=cortex-a9" \
     CFLAGS="-Os -ffunction-sections -fdata-sections" LDFLAGS="-static -Wl,--gc-sections"
```

The code only needs Linux 2.6.x-era APIs: `epoll` (the old
`epoll_create(1)` API), `clock_gettime`, `sendto`/`recvfrom`.

## Platform notes

- Linux is required: the event loop is epoll-based. Porting to other systems
  means porting the event loop (select/WSA) - the network stack itself (lwIP)
  is portable.
- Windows builds (win32/win64) exist: the POSIX calls are remapped through
  `src/oscompat.h` (WSAPoll-based epoll emulation), nothing extra is compiled
  into the Linux binaries. Version 1.4.0 fixes the 1.3 Windows startup hang
  (two preprocessor-name collisions in `src/oscompat_win.c` that folded
  `x_inet_pton` and the socket wrappers into infinite self-recursion) and
  resolves `InetPtonA`/`BCryptGenRandom` dynamically.
- Only TCP inside the tunnel (no UDP ASSOCIATE in SOCKS5), and no SOCKS
  username/password authentication.

## Changes in 1.5.3

- Performance: lwIP TCP windows raised from 2*MSS / 4*MSS (2480 / 4960
  bytes, no scaling) to 64 KB receive / 32 KB send with RFC 1323 window
  scaling (factor 4). Per-connection throughput used to be capped at
  ~window/RTT - a few hundred kbit/s on typical RTTs, which made video
  streaming barely usable; it is now in the Mbps range (the WireGuard
  tunnel, the server and the keys are unchanged - the ceiling was purely
  the userspace TCP stack inside warpw).
- The tunnel->client data path was reworked for the bigger window: pbuf
  chains delivered by lwIP are queued per session and consumed (and
  tcp_recved() credited) only as the client socket accepts data, so the
  pending queue is bounded by the advertised window. The per-session
  staging buffer is now allocated on demand (TCP_WND bytes) instead of a
  fixed 8 K array in every session slot. Every queued pbuf is freed
  exactly once (on consumption, on session destroy, on abort/error
  paths), so the rework leaks nothing; static pools were raised to match
  the bigger window: PBUF_POOL_SIZE 96 -> 192, MEMP_NUM_TCP_SEG
  768 -> 1024, MEMP_NUM_PBUF 160 -> 256.

## Changes in 1.5.2

- DNS cache reworked: one entry per name holds both address families and is
  written whenever at least one family has an answer (the other slot simply
  stays empty). A family that was queried and has no record is remembered
  for 60 s (negative cache): a name like `ipv6.icanhazip.com` (AAAA only)
  no longer triggers a doomed A query on every connection - the repeated
  `dns: resolving ...` + `-> (failed)` pair and the wait for it disappear.
  Expiry still honors the real reply TTL (capped at 300 s); answers served
  from the lwIP resolver cache now populate the warpw cache as well, and a
  late answer that arrives after the Happy Eyeballs grace timer fired is
  cached too instead of being dropped.
- The cached addresses are tried in a recorded order. Happy Eyeballs
  records per name the family that won the last connect race (IPv6 first
  until the first winner is recorded); `-ipv 46`/`-ipv 64` keep the
  option-fixed order. The winner is recorded on every successful tunnel
  connect, so after a switch to IPv4 the next connects try IPv4 first.
- Address family options merged: `-4`, `-6`, `-46`, `-64` are replaced by
  a single `-ipv N` (0 = auto / Happy Eyeballs, 4, 6, 46, 64). The default
  is unchanged.
- DNS result records (`dns: NAME -> ADDRESS`, `-> (failed)`) moved from
  info to debug; with `-n` only the `dns: resolving NAME` lines (real
  resolver queries, i.e. cache misses) stay at info.
- Happy Eyeballs fixed for cached names: a fully cached dual resolve fired
  the session callback synchronously and target_start then rewound the
  session state to RESOLVING, so the 250 ms parallel second-family attempt
  never started for cache hits, and the session carried a stale resolve
  slot that could later cancel an unrelated request. Resolve calls now
  report a synchronous fire explicitly (WARPW_DNS_FIRED); the cancelable
  slot and the RESOLVING state are only set for a really pending resolve,
  and the second-family direction is symmetric (the recorded order may
  prefer IPv4).
- One-time ~50 KB memory leak in the fallback report loader fixed: when
  `speed_only` was set and no line carried a speed, the retry lost the
  first parsed endpoint list.

## Changes in 1.5.1

- The armv7l binary is produced with a GCC toolchain again (armv7-a,
  soft-float, static musl). The 1.5.0 armv7l binary was built with
  `zig cc` and crashed with `Illegal instruction` on ARMv7-A routers whose
  kernel does not enable floating-point/NEON for userspace - see the build
  notes above. No functional source changes; 1.5.1 binaries are identical
  to 1.5.0 in behavior.

## Changes in 1.5.0

- `dnsname` liveness probe in `[fallback]`: WG keepalives never get answers
  from the server, so they cannot prove liveness. With `dnsname = <name>` a
  real DNS query is sent through the tunnel on the keepalive timer
  (KeepaliveTimeout + 1 s offset); an answer is logged in debug, a missing
  answer counts as a server failure for the fallback counter. Both DNS caches
  are bypassed for the probe, and the probe result is not cached. Keepalives
  keep flowing (they hold the NAT/route state on the server).
- In-memory DNS cache: 32 entries, LRU eviction, names refreshed on hit.
  Expiry honors the real TTL from the DNS reply (capped at 300 s, default
  60 s when the reply carries no usable TTL). Long names (>= 128 bytes)
  bypass the cache. Implemented above the lwIP resolver; the lwIP resolver
  gained two small hooks (`warpw_dns_forget`, `warpw_dns_name_ttl`) - see
  PATCHES.md.
- Trace log level (`-x 3`, tag `TRC`): per-packet tunnel tx/rx records live
  here now, so debug stays readable. WG system packets are labeled explicitly
  in debug: `sending handshake initiation (+junk)`, `received handshake
  response`, `keepalive sent/received`, cookie replies, and server-rekey
  initiations. Bulk traffic records no longer carry the raw `wg type` number.
- Log level reshuffling: session kills (client disconnects, timeouts) moved
  from info to debug; tunnel connect/reconnect (`tunnel connected: session
  established with ip:port`) moved from debug to info. The fallback switch
  log already shows the new `address:port`.
- Config path handling on Windows: a relative config name is also searched
  next to the executable (shortcut / different-working-directory launches),
  and the "cannot open config" error now prints the current directory.
- `bind` failure on an already-used port now hints at a leftover running
  instance (`address already in use (another warpw instance is still
  running?)`).
- Makefile: `WINCC64`/`WINCC32` variables allow building the Windows targets
  with a different compiler driver (e.g. `zig cc`).

## Changes in 1.4.0

- Destination address family selection (RFC 8305 Happy Eyeballs by default,
  plus `-4`, `-6`, `-46`, `-64`). A dual-family resolver (`tun_resolve2`)
  queries A and AAAA in parallel through the tunnel (a 1.5 s grace timer
  proceeds with the first result if the other family is silent), the session
  state machine races the two connection attempts (primary + secondary pcb
  per session), and the winner is promoted while the loser is aborted.
  Strict modes fall back to the other family on resolve failure, connect
  refusal, instant `ERR_RTE` or the 10 s connect timeout.
- Windows startup hang fixed. Root cause: name collisions between
  `oscompat.h`'s POSIX-name mapping and mingw headers. `ws2tcpip.h`
  (`_WIN32_WINNT >= 0x0600`) defines `#define InetPtonA inet_pton`, so the
  `x_inet_pton` body expanded into a call to itself - an infinite
  tail-recursion compiled to a jump-to-self; the first `inet_pton` call while
  parsing the config `Address` spun at 100% CPU forever (banner printed, no
  errors). Likewise the socket wrappers (`x_sendto`, `x_accept`, ...) called
  their own POSIX names, which the macros had mapped back onto the wrappers,
  so the first outgoing packet exhausted the stack. Both classes are fixed:
  `InetPtonA`/`InetNtopA` are resolved dynamically (with an `inet_pton`/
  `inet_ntop` fallback), and the wrappers `#undef` the POSIX mappings and
  call the real winsock functions. `bcrypt.dll` is loaded with
  `LoadLibraryA` so `BCryptGenRandom` is found even when the DLL is not
  mapped yet.
- `MEMP_NUM_SYS_TIMEOUT` raised to 48 (dual-resolve grace timers).

## Changes in 1.3.1

- IPv6 inside the tunnel works end to end. Two defects are fixed:
  inbound IPv6 packets from the peer were dropped by an unimplemented
  cryptokey-routing filter (`::/0` allowed-ip entry added and honored), and
  the tunnel's own IPv6 address as well as resolved AAAA targets were
  byte-swapped on little-endian hosts (wrong `htonl/ntohl` conversions),
  which corrupted the packet source address and made every IPv6 connection
  time out. Log lines now print IPv6 addresses in their canonical form.
- Fallback reworked: the error counter is fed by WG server failures only
  (unanswered handshake initiations every 15 s, session reset, hard UDP
  send errors). DNS failures and per-site connect timeouts no longer
  trigger an endpoint switch.
- HTTP absolute-URI requests with a bare `[v6]` host (no port) are parsed
  with the default port 80 instead of failing.
- Makefile: named targets (`debug`, `armv7-soft`, ...) delegate to a
  recursive make call so the binary is built with the correct name and
  flags (previously every named target produced `bin/warpw-native`).
- `third_party/lwip/src/core` is included again (it was missing from the
  previous source archive, which made standalone builds impossible).

## Repository layout

```
src/                  warpw sources
arch/                 lwIP port headers (cc.h, sys_arch.h)
lwipopts.h            lwIP configuration for warpw
PATCHES.md            description of the wireguard-lwip patch
third_party/lwip      lwIP 2.1.2 (BSD-3-Clause, see COPYING)
third_party/wireguard-lwip  wireguard-lwip (BSD-3-Clause, see LICENSE),
                      patched for userspace UDP and IPv6 - see PATCHES.md
examples/             example configs and a sample report file
.github/workflows/    release build matrix
```

## License

warpw is released under the MIT License - see [LICENSE](LICENSE).
The vendored libraries keep their own licenses: lwIP is BSD-3-Clause
(`third_party/lwip/COPYING`), wireguard-lwip is BSD-3-Clause
(`third_party/wireguard-lwip/LICENSE`), the reference Curve25519
implementation in `third_party/wireguard-lwip/src/crypto/refc` carries its own
license (`x25519-license.txt`). See [NOTICE.md](NOTICE.md) for details.
