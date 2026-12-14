# Benchmarks and limitations

All numbers below come from real Speedtest runs over the actual relay path — a
Mac client to a self-hosted Linux server through VK's call relays. Throughput
is path-dependent: the bottleneck is the route between your network, the
relays, and the server, not your local link speed. It also varies with the
time of day, your ISP, the chosen Speedtest endpoint, the hook count, and the
build used. The same setup measured 8, 65, and 10 Mbps across one evening on
the same Wi-Fi.

Earlier command-line runs in November 2026 generally measured higher download
speeds (roughly 30–53 Mbps) than the December 2026 macOS app sessions on home
Wi-Fi (roughly 8–15 Mbps, with occasional 50–65 Mbps windows). Both periods
used the same relay transport and runtime; the difference tracks the network
path and time of day, not a separate client code path.

## Throughput

| Period / build | Setup | Download | Upload | Context |
|---|---|---|---|---|
| Nov 2026, CLI | 20 lanes | 27.7 Mbps | 22.6 Mbps | smaller deployment |
| Nov 2026, CLI | 30 lanes | 43.8 Mbps | 26.6 Mbps | Stockholm, Telenor |
| Nov 2026, CLI | 30 lanes | 38.5 Mbps | 16.9 Mbps | Stockholm, Internetnord |
| Nov 2026, CLI | 30 lanes | 44.8 Mbps | 18.5 Mbps | Stockholm, Tele2 |
| Nov 2026, CLI | 60 lanes | 36.7–52.9 Mbps | 18.4–27.7 Mbps | four Stockholm endpoints; median 41.2 / 26.2 |
| Nov 2026, CLI | 60 lanes | 51.7 Mbps | 70.9 Mbps | Stockholm, KamaTera |
| Nov 2026, CLI | 40 lanes, LTE | 56.9 Mbps | 5.6 Mbps | mobile path |
| Dec 2026, app | 30 lanes, home Wi-Fi | 14.7 Mbps | 46.8 Mbps | Ookla through the full relay path |
| Dec 2026, app | 60 lanes, home Wi-Fi | 9.6 Mbps sustained | — | 1 GB pulled in 14.9 min, zero disconnects, one lost packet |
| Dec 2026, app | 60 lanes, home Wi-Fi, good window | 64.7 Mbps | 68.9 Mbps | single flow; 25 MB / 20 MB probes |

Why the numbers move around: VK speed-shapes each relay lane (roughly 2–5
Mbps per lane, community-documented), so aggregate speed scales with the lane
count — and evening congestion on your own ISP stacks on top of that. Results
from different months, endpoints, or networks are not a controlled comparison.

## Stability

One 11-minute OS-level run: exact 64 KiB transfers, 4 WireGuard rekeys, 69
binding keepalives, 1 allocation refresh, clean teardown. Under a sustained
1 GB download the probe supervisor absorbed two consecutive verification
misses, logged recovery, and never dropped the session. The session only
tears down on a confirmed route or public-exit mismatch — a lost ping under
load just triggers a bounded retry.

## Test suites

71 loopback/media/bootstrap fixtures plus 11 operator/controller suites run
green on every change, including sanitizer builds of the core paths.
