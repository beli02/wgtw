<p align="center">
  <img src="docs/dragon-blue.png" width="180" alt="WGTW dragon logo">
</p>

# WGTW WireGuard TurnWire

**Free and open-source VPN client and server**

English · [Русский](README.ru.md)

**Free and open-source VPN client for macOS, plus the server side.** Your
WireGuard VPN traffic gets disguised as ordinary video-call traffic: VK's own
call relays — the servers that carry VK video calls — carry your encrypted
VPN packets instead. To your network, it looks like you're just on a call. To
WireGuard, nothing changes at all: same encryption, same keys, same security
as a normal WireGuard tunnel, because it *is* one.

The app is free, but it's self-hosted — you'll need your own VPS (a couple of
bucks a month) and a call invite for the relay credentials. The relay never
sees anything readable — only encrypted packets shaped like call media. Your
exit is your own server, not somebody else's.

![Disconnected](docs/screenshots/disconnected.png)
![Connected](docs/screenshots/connected.png)

## How it works (short version)

I grab temporary relay credentials from a call invite, rent a bunch of relay
lanes, wrap every WireGuard packet in a call-media envelope, and stream them
through those lanes to my server. The server unwraps them and feeds the real
WireGuard peer. Packets come back the same way.

If you want the actual detail — packet paths, components, the probe
supervisor, credential pooling — read
[docs/architecture.md](docs/architecture.md).

## Getting started

Three things: this app on a Mac (macOS 26+), a small Linux server with a
public IP, and a call invite for the relay credentials.

```sh
cmake -S tools/wgtw_operator/native -B build/native -DCMAKE_BUILD_TYPE=Release
cmake --build build/native --target wgtw_mac_operator wgtw_mac_helper
tools/wgtw_mac_app/build_wgtw_app.sh build/mac-beta build/native/wgtw_mac_operator
tools/wgtw_mac_app/package_wgtw_beta.sh build/mac-beta/WGTW.app build/mac-beta/WGTW-0.1.3-beta.dmg
```

Server setup, profile preparation, and the full walkthrough live in
[tools/wgtw_mac_app/ACCEPTANCE-RUNBOOK.md](tools/wgtw_mac_app/ACCEPTANCE-RUNBOOK.md).
Fair warning: you should be comfortable with a terminal — the server needs
an operator.

## Speed

It's a VPN over shaped relay lanes, so throughput depends on how many lanes
you run and how good your network's route to the relays is. Real numbers from
my own use (they vary a lot with time of day, endpoint and network):

| Setup | Download | Upload |
|---|---|---|
| 30 lanes, Nov CLI build | 43.8 Mbps | 26.6 Mbps |
| 60 lanes, Nov CLI build | 36.7-52.9 Mbps | 18.4-27.7 Mbps |
| 60 lanes, Nov CLI build (best) | 51.7 Mbps | 70.9 Mbps |
| 30 lanes, Dec app build, home Wi-Fi | 14.7 Mbps | 46.8 Mbps |
| 60 lanes, Dec app build, home Wi-Fi | 9.6 Mbps sustained over a 1 GB pull | — |
| 60 lanes, Dec app build, good window | 64.7 Mbps | 68.9 Mbps |

Earlier November CLI runs generally measured faster downloads than the
December app runs on the same home Wi-Fi; the client path is the same, and the
difference tracked the network route and time of day.

The full table with context is in [docs/benchmarks.md](docs/benchmarks.md).

## What I'm working on

Right now I'm building a **Windows 11 client** and an **Android client**.

## Want to help? (iOS)

I'd love to ship an iOS client too, but Apple requires a paid developer
account (or an organization account) to distribute VPN apps. If you know a
clean way to get this done officially — or you're part of an organization
that could help — that information would be amazing. Reach out at
**blagoevski.dimitar25@gmail.com**.

## Honest limits

- One client per server deployment, and the server needs an operator.
- The tunnel is IPv4-only. IPv6 and DNS don't go through it yet, and there's
  no kill switch (disable IPv6 while connected).
- The relay sees *that* you're talking and packet sizes — never the content.
- VK rate-limits and shapes its relays. Reconnect bursts can trip flood
  control (wait a bit and retry), and each relay lane is speed-shaped, so
  total speed scales with the lane count.
- Not security-audited. WireGuard's crypto is untouched, but I haven't had
  this formally reviewed.

More detail in [docs/benchmarks.md](docs/benchmarks.md).

## A huge thanks to these projects — they have been a great help

- **[CSQTT](https://github.com/amurcanov/csqtt)** — their architecture helped
  me plan mine, and a lot of walls I hit, I solved with their help.
- **[vk-turn-proxy](https://github.com/cacggghp/vk-turn-proxy)** by cacggghp —
  the DTLS-based relay tunnel this whole family grew from.
- **[vk-turn-proxy-macos](https://github.com/genkauzen/vk-turn-proxy-macos)** —
  their client answered a lot of my "how do I fix this" questions.
- **[vk-turn-proxy-ios](https://github.com/anton48/vk-turn-proxy-ios)** —
  same here; their docs and worker handling saved me hours.

And of course **[WireGuard](https://www.wireguard.com/)** — the actual VPN.
WGTW just carries its packets.

## License

[MIT](LICENSE). Third-party projects keep their own licenses.
