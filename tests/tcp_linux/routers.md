# Change IPv6 routers on a live TAP

An Omega station keeps one UDP channel open while Linux advertises,
withdraws and restores two IPv6 default routes. The Linux kernel replies
through the selected interface. The same experiment with an incorrect
Ethernet source for the second router must stop before sending UDP.

The [TCP handover](handover.md) uses the same two routers and one socket
through loss and sequence wrap. A [separate case](silent.md) blocks
neighbor probes without withdrawing routes. The replay target below
covers all six traces.

## Follow the decisions

| Event | Decision | Evidence |
| --- | --- | --- |
| Two advertisements arrive | [acquire](main.omg) requires the primary address proposal, a successful duplicate address check, and a live router pair | The station emits a Neighbor Solicitation for its address. Only the authorized pair reaches the first UDP send |
| A router changes | [slaac.receive](../../integrations/cathedral/slaac.omg) checks the link, then [lifetimes.receive](../../stack/configuration/lifetimes.omg) checks the pinned IP and MAC and commits routes | A zero router lifetime removes that default route while the prefix remains usable |
| A datagram is ready | [output](routers.omg) checks route selection, neighbor confirmation and the actual destination MAC before TAP submission | The station resolves each next hop again after withdrawal and restoration |
| A reply arrives | [input](routers.omg) validates the current route and exact UDP channel. After secondary confirmation it also replays the first captured reply in memory | The original frame from the former next hop is discarded. The Linux reply through the new hop delivers the expected bytes |
| Both routers are gone | [advance](routers.omg) checks removal of the second neighbor and attempts to send `none` | `NoRoute` and zero output bytes. The live trace contains no extra datagram |
| The primary returns | [exercise](routers.omg) verifies the final echo, unbinds the channel and withdraws the address | No remaining default route. The session is idle |

## Replay without a device

From the Network root, run

```bash
make inspect
make -f tests/tcp_linux/routers.mk replay
build/inspect/inspect tests/tcp_linux/routers-live.pcap \
    --tsv eth.src,eth.dst,ndp.ra.lifetime,udp.payload --where 'udp || icmp.type==134'
```

[The live trace](routers-live.pcap) contains three data exchanges.
[The refusal trace](routers-refused.pcap) contains real advertisements
from the approved primary and the wrong secondary MAC. The offline check
uses frame ordering, router lifetimes, link addresses, UDP ports, payloads
and checksum verdicts. Session state and the in-memory replay are checked
by the running application.

## Run with Linux peers

Use the [TAP prerequisites](README.md), a kernel with private macvlan
support, dnsmasq with IPv6 RA, socat, dumpcap and TShark. Keep the pinned
Cathedral checkout beside Network. From the Network root, run

```bash
make inspect
make -f tests/tcp_linux/routers.mk run
```

Set `DNSMASQ`, `SOCAT` or `DUMPCAP` to select specific binaries.
`DNS_LIB` and `DUMP_LIB` optionally supply per-tool library paths.
[The harness](routers.mk) prints the two fresh artifact directories under
`build/routers/`. The expected messages are `PASS: router profile live`
and `PASS: router profile refused`.

Each case starts in a new user and network namespace and requires only
loopback and empty IPv4 and IPv6 main route tables. The station opens an
exclusive TAP. Linux creates two macvlan interfaces in private mode on
that TAP. The harness checks the exact links and connected routes before
starting peers and after changing the Linux return path. There is no
bridge, external interface, DNS server or forwarding to other networks.
Run the isolated recipe only. The test executable does not create a
namespace itself.

| Role | Addresses | Link address |
| --- | --- | --- |
| Omega station | `2001:db8:1::1` port 48180 | `02:00:00:00:00:01` |
| Primary | `fe80::2`, `2001:db8:1::2` | `02:00:00:00:00:02` |
| Secondary | `fe80::3`, `2001:db8:1::3` | `02:00:00:00:00:03` or ending in `04` for refusal |
| Echo | `2001:db8:2::2` port 18180, assigned to Linux loopback | The selected Linux interface |

The station has 12 seconds to install both routers, 45 seconds overall
and a bounded number of turns. The outer namespace deadline is 60 seconds.
Each echo server handles one datagram. Capture stops after at most 512
frames of 1514 bytes each. Any reported drops fail the comparison.
TShark verifies both IP addresses and independently checks the packet
columns against the Network inspector. The comparison converts Ethernet
addresses to unsigned decimal and maps TShark's valid checksum value
`1` to the inspector's `2`.

## Limits

The two Linux router identities share a kernel. The echo service is
off-link from the station's perspective and local to that kernel.
The host chooses the Linux return path explicitly. This verifies next-hop
changes, neighbor invalidation and UDP continuity through announced route
withdrawals. It does not exercise physical routers, unannounced outages,
multi-hop forwarding or TCP migration. Matching a configured MAC and
link-local address does not authenticate a router.

## Reference run

The captures came from [Network 601e60b](https://github.com/CathedralOS/Network/commit/601e60b9519a65276a53d1dca95caf9c2ce4594d)
with Omega `b74e4359739bf9552b03f121240c735c51a1c224` and Cathedral
`cca8bf49a568db15db102940f8e359f5017e2a3a`. Linux 6.18.64,
dnsmasq 2.91, socat 1.8.0.3 and dumpcap and TShark 4.4.19 were used.
Both transfers to dumpcap had zero reported drops.

| Case | Frame numbers | Observation |
| --- | --- | --- |
| Live | 6–7 | Both router identities advertise 1800 seconds |
| Live | 18–19 | Primary carries `one` and its echo |
| Live | 24 | Primary advertises zero seconds |
| Live | 27–28 | Secondary carries `two` and its echo |
| Live | 32–36 | Secondary withdraws. Traffic waits until the primary advertises 2000 seconds |
| Live | 39–40 | Restored primary carries `end` and its echo. The application returns 0 |
| Refused | 6, 8 | Secondary with MAC ending in `04` and approved primary. No UDP in 21 frames. The application returns 40 |

Each successful UDP payload ends with a newline.
