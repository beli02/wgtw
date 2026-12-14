# Standard WireGuard adapter

The C++ WGTW transport is unchanged. This separate companion uses the official
WireGuard-Go device for all cryptography, protocol, cookies, replay and rekey.
Its small `conn.Bind` implementation fixes the UDP socket to IPv4 localhost and
the configured WGTW source/destination, with the existing 1178-byte outer cap.
It reuses the official endpoint representation instead of implementing cookie
address encoding. MTU 1120 leaves room for WireGuard data overhead and padding.

`check` mode uses WireGuard-Go's netstack for a real encrypted handshake,
ICMP echo and 64 KiB SHA256 transfer without changing OS interfaces/routes.
`tun` mode uses its Darwin utun driver, one fixed private peer /32 and a
user-owned lease. The administrator helper installs a root-owned profile/binary;
the current default route, DNS, global PF and existing VPN are untouched.

Official source pins:

- WireGuard-Go: `b3bc704ef0ee21a36298601a9e1e5ff90377ac52` (MIT), fetched into
  `build/011-deps/wireguard-go`, used read-only through the local module replace.
- WireGuard tools: `a998407747005ea7e4e0258d96f105c97241e1d3` (GPL-2.0), built
  as a separate `wg` executable for standard key/config operations.
- Transitive module versions/checksums are in `go.mod` and `go.sum`; original
  dependency license notices remain in the source/module cache. WireGuard tools
  code is not linked into WGTW. No CSQTT implementation is copied.

Build from the project root with project-local caches:

    GOMODCACHE="$PWD/build/011-go/mod" GOCACHE="$PWD/build/011-go/cache" GOENV=off GOTOOLCHAIN=local CGO_ENABLED=0 go build -C tools/wgtw_wireguard -o ../../build/011/wgtw-wireguard .

Focused race checks use the same caches with `go test -C tools/wgtw_wireguard
-race -v ./...` (CGO enabled for the race detector). Network tests own only
loopback sockets.
