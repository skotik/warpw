# warpw - Makefile
#
# Default target builds a native binary (statically linked by default).
#
#   make                     - native build (host compiler, bin/warpw-native)
#   make debug               - native ASan/UBSan debug build (bin/warpw-dbg)
#   make NAME=x86_64-linux CC=... ARCH="..." CFLAGS=... LDFLAGS=...
#                            - generic parameterized build
#   make armv7-soft          - armv7 soft-float (needs arm-linux-gnueabi-gcc)
#   make armv7-hard          - armv7 hard-float (needs arm-linux-gnueabihf-gcc)
#   make armv6-soft          - armv6 soft-float (needs arm-linux-gnueabi-gcc)
#   make aarch64-linux       - aarch64 (needs aarch64-linux-gnu-gcc)
#   make i686-linux          - i386 (needs i686-linux-gnu-gcc)
#   make win64               - Windows x86_64 (needs x86_64-w64-mingw32-gcc)
#   make win32               - Windows i386 (needs i686-w64-mingw32-gcc)
#   make clean

LWIP := third_party/lwip/src
WG   := third_party/wireguard-lwip/src
SRC  := src
OUT  := bin

NAME ?= native
CC   ?= cc
CFLAGS   ?= -Os -Wall -Wextra -Wno-clobbered
LDFLAGS  ?= -static
ARCH     ?=

INC := -I. -Iarch -I$(SRC) -I$(LWIP)/include -I$(WG)
COMMON := $(INC) -std=gnu99 -fno-stack-protector -DWARPW_UDP_HOOK=1 -DWARPW_AWG_HOOK=1

# Per-target section flags.
#
# ELF targets: both flags here + '-Wl,--gc-sections' in the CI LDFLAGS prune
# unused functions/data (that is why the musl binaries are ~150-260 KB).
#
# PE (mingw) targets: -ffunction-sections only, NO -fdata-sections. mingw GCC
# renames every variable's section to '.data$<name>' and, unlike '.bss$<name>',
# gives it REAL file contents, so every zero-initialized global (the ~1.5 MiB
# g_sessions[64] pool, lwIP's memp pools, ram_heap, ...) would be written into
# the .exe as megabytes of zero bytes instead of living in .bss for free.
# Removing -fdata-sections puts all zero-init arrays back into .bss at zero
# file cost (verified locally with gcc-mingw-w64 14.2.0).
SECTS     := -ffunction-sections -fdata-sections
SECTS_WIN := -ffunction-sections

LIB_C := \
	$(LWIP)/core/init.c \
	$(LWIP)/core/def.c \
	$(LWIP)/core/dns.c \
	$(LWIP)/core/inet_chksum.c \
	$(LWIP)/core/ip.c \
	$(LWIP)/core/mem.c \
	$(LWIP)/core/memp.c \
	$(LWIP)/core/netif.c \
	$(LWIP)/core/pbuf.c \
	$(LWIP)/core/sys.c \
	$(LWIP)/core/tcp.c \
	$(LWIP)/core/tcp_in.c \
	$(LWIP)/core/tcp_out.c \
	$(LWIP)/core/timeouts.c \
	$(LWIP)/core/udp.c \
	$(LWIP)/core/altcp.c \
	$(LWIP)/core/altcp_alloc.c \
	$(LWIP)/core/altcp_tcp.c \
	$(LWIP)/core/ipv4/icmp.c \
	$(LWIP)/core/ipv4/ip4.c \
	$(LWIP)/core/ipv4/ip4_addr.c \
	$(LWIP)/core/ipv4/ip4_frag.c \
	$(LWIP)/core/ipv6/icmp6.c \
	$(LWIP)/core/ipv6/ip6.c \
	$(LWIP)/core/ipv6/ip6_addr.c \
	$(LWIP)/core/ipv6/nd6.c \
	$(LWIP)/core/ipv6/mld6.c \
	$(WG)/wireguard.c \
	$(WG)/wireguardif.c \
	$(WG)/crypto.c \
	$(WG)/crypto/refc/blake2s.c \
	$(WG)/crypto/refc/chacha20.c \
	$(WG)/crypto/refc/chacha20poly1305.c \
	$(WG)/crypto/refc/poly1305-donna.c \
	$(WG)/crypto/refc/x25519.c

APP_C := \
	$(SRC)/log.c \
	$(SRC)/config.c \
	$(SRC)/junk.c \
	$(SRC)/awg.c \
	$(SRC)/tunnel.c \
	$(SRC)/session.c \
	$(SRC)/fallback.c \
	$(SRC)/main.c

# oscompat_win.c is compiled only for the Windows targets
LIB_C_WIN := $(LIB_C) $(SRC)/oscompat_win.c

OBJS := $(patsubst %.c, %.o, $(notdir $(LIB_C) $(APP_C)))
W64OBJS := $(patsubst %.c, %.w64.o, $(notdir $(LIB_C_WIN) $(APP_C)))
W32OBJS := $(patsubst %.c, %.w32.o, $(notdir $(LIB_C_WIN) $(APP_C)))

vpath %.c $(LWIP)/core $(LWIP)/core/ipv4 $(LWIP)/core/ipv6 \
	$(WG) $(WG)/crypto/refc $(SRC)

.PHONY: all debug armv7-soft armv7-hard armv6-soft aarch64-linux i686-linux \
	win64 win32 all-win64 all-win32 clean

all: $(OUT)/warpw-$(NAME)

$(OUT)/warpw-$(NAME): $(OBJS) | $(OUT)
	$(CC) $(LDFLAGS) $(ARCH) $^ -o $@ -lm

%.o: %.c
	$(CC) $(COMMON) $(SECTS) $(CFLAGS) $(ARCH) -c $< -o $@

$(OUT):
	mkdir -p $(OUT)

# Named convenience targets delegate to a recursive make call so that
# NAME/CC/ARCH/CFLAGS are set as global command-line variables for every
# rule (target-specific variables would not affect prereq lists, which are
# expanded at parse time).
debug:
	$(MAKE) NAME=dbg CFLAGS="-O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer" LDFLAGS="-fsanitize=address,undefined" all

armv7-soft:
	$(MAKE) NAME=armv7-soft CC=arm-linux-gnueabi-gcc ARCH="-march=armv7-a -mfloat-abi=soft" all

armv7-hard:
	$(MAKE) NAME=armv7-hard CC=arm-linux-gnueabihf-gcc ARCH="-march=armv7-a" all

armv6-soft:
	$(MAKE) NAME=armv6-soft CC=arm-linux-gnueabi-gcc ARCH="-march=armv6 -mfloat-abi=soft" all

aarch64-linux:
	$(MAKE) NAME=aarch64-linux CC=aarch64-linux-gnu-gcc all

i686-linux:
	$(MAKE) NAME=i686-linux CC=i686-linux-gnu-gcc all

WINCC64 ?= x86_64-w64-mingw32-gcc
WINCC32 ?= i686-w64-mingw32-gcc

# Windows: POSIX calls are remapped by src/oscompat.h; WSAPoll/BCrypt are
# resolved dynamically, only ws2_32 is linked.
# Override the compiler with WINCC64/WINCC32 when using a different driver,
# e.g.:  make WINCC64="zig cc -target x86_64-windows-gnu" win64
win64:
	$(MAKE) CC="$(WINCC64)" all-win64

win32:
	$(MAKE) CC="$(WINCC32)" all-win32

$(OUT)/warpw-win64.exe: $(W64OBJS) | $(OUT)
	$(CC) -static -s $^ -o $@ -lws2_32

$(OUT)/warpw-win32.exe: $(W32OBJS) | $(OUT)
	$(CC) -static -s $^ -o $@ -lws2_32

all-win64: $(OUT)/warpw-win64.exe

all-win32: $(OUT)/warpw-win32.exe

%.w64.o: %.c
	$(CC) $(COMMON) $(SECTS_WIN) -Os -Wall -Wextra -c $< -o $@

%.w32.o: %.c
	$(CC) $(COMMON) $(SECTS_WIN) -Os -Wall -Wextra -c $< -o $@

clean:
	rm -rf $(OUT) *.o *.w64.o *.w32.o
