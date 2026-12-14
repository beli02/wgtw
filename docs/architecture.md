# Architecture

WGTW carries ordinary WireGuard VPN packets through TURN relays. WireGuard
continues to own VPN encryption, peer authentication, tunnel addresses, and
routing. WGTW owns the delivery path around those encrypted packets: it rents
a relay allocation, wraps each encrypted datagram in an authenticated media
envelope, and delivers it to your server.

Think of it as sealed parcels and a delivery service: WireGuard seals the
parcel. WGTW receives it at a local counter, puts it in a media envelope,
rents a relay address, and delivers it to the server. The server removes the
envelope and passes the still-sealed parcel to WireGuard.

## Paths

Setup (per session) and data (per packet) are kept separate; slow HTTPS work
never stalls packet IO.

### Outbound

1. An application packet enters the client WireGuard tunnel.
2. WireGuard encrypts it and sends UDP to WGTW's loopback address.
3. WGTW accepts only the configured local WireGuard source endpoint.
4. MediaSession produces one SRTP datagram containing that encrypted datagram.
5. TurnTransport sends it through the authenticated allocation to the fixed
   server peer. Client-to-relay packets carry TURN framing.
6. The relay removes TURN framing and forwards SRTP to the server socket.
7. The server validates the authenticated session, unprotects SRTP, and
   hands the recovered datagram to the integrated mux plane (or, in
   per-process mode, through a dedicated localhost hop socket).
8. Kernel WireGuard authenticates/decrypts and applies its own routing policy.

### Return

1. Server WireGuard encrypts the reply to the same dedicated WGTW socket.
2. The server protects it with the session's outbound SRTP keys and sends it
   to the client's relayed address — not the private address, not the control
   port.
3. The relay delivers it through the client's allocation/channel.
4. The client verifies the reported peer, authenticates/unprotects SRTP, and
   forwards only to the configured local WireGuard endpoint.

## Components

| Component | Responsibility | Location |
|---|---|---|
| LocalDatagramPort | Accept ciphertext from one configured WG endpoint; deliver verified replies; never learn new peers from arbitrary packets | `src/udp/` |
| TurnTransport | Allocate, authenticate, permissions/channels, refresh, bounded close; exchange datagrams only with the fixed server | pinned reTurn under `tools/return_build_probe/` |
| MediaSession | DTLS handshake/identity, SRTP keys, protect/unprotect, replay state; no forwarding before ready | `src/media/` |
| Provisioning | Invite file → validated temporary relay configuration, bounded HTTPS, sanitized errors | `src/provision/`, `tools/wgtw_runtime/bootstrap_job.*` |
| Session controller | One session's readiness, buffers, teardown; exposes counters | `src/session/` |
| Mux plane | One scheduler/pacer/FIFO shared by the standalone mux and the integrated in-process plane; bounded queues | `tools/wgtw_runtime/mux_core.hpp` |
| Credential pool | Reuse relay credentials across reconnects; seats returned on confirmed deallocation | `tools/wgtw_runtime/bootstrap_job.cpp` |
| Mac operator | Supervises lanes, helper-based activation, periodic tunnel verification with bounded retry | `tools/wgtw_operator/native/` |
| Mac app | SwiftUI window over the operator; menu-bar status; profile management | `tools/wgtw_mac_app/` |
| WireGuard shim | Go helper binding the official WireGuard engine to the loopback socket | `tools/wgtw_wireguard/` |

## Probe supervision

After the tunnel is verified, a supervisor probes route, ping, transfer and
public exit on a fixed interval. Startup verification is strict: any startup
failure tears the session down. After verification, a transient miss (a lost
ping under load) enters a bounded retry window — the session stays up and
traffic keeps flowing; recovery is logged. A confirmed mismatch (tunnel route
gone, public exit not the server) tears down immediately. See
`tools/wgtw_operator/native/os_probe_policy.hpp`.

## Credential pooling

Relay credentials are cached per profile slot and reused across sessions.
Each session reserves seats per relay endpoint; on shutdown the seats are
returned as `released` only after the TURN deallocation is confirmed, so an
unconfirmed teardown quarantines its seats instead of lying about them. Local
seat exhaustion is reported as a local condition, never as a provider error.
