# Direct Ethernet between Cathedral and Linux

Use [the sharing guest](README.md) with a Linux TAP when you need
Linux to see the guest's actual IP addresses, transport segments,
acknowledgements and resets. QEMU emulates the VirtIO NIC. Linux
terminates both TCP connections, dnsmasq supplies DHCP or IPv6 router
advertisements and DNS, and
nginx serves the synthetic HTTP resources.

## Run the IPv4 boots

Prepare the [guest compiler, inspector and kernel](../cathedral/README.md#build-the-kernel).
Use Linux with `/dev/net/tun`, unprivileged user and network namespaces,
iproute2, iptables with the statistic and length matches, dnsmasq with
DHCP support, nginx, TShark and QEMU with the TAP backend. Set
`NGINX_BIN`, `DNSMASQ` and `DNS_LIB` if using extracted binaries.

```bash
make -C "$NETWORK" -f examples/cathedral/Makefile tap GUEST=sharing
```

The [recipe](tap.mk) enters a fresh namespace per boot. Before
configuration it requires a different namespace identity, only loopback
and empty IPv4 and IPv6 route tables. The only new link is `guest-tap`.
In IPv4 mode it must have exactly the connected IPv4 subnet route
and no IPv6 route.
The recipe repeats those checks before QEMU starts and after it exits.
There is no bridge, network helper script, default route or upstream DNS.
If isolation fails, stop. Keep these cleartext fixtures inside the lab.

| Role | Address | Link address |
| --- | --- | --- |
| Linux peer | 10.0.2.2/24 | 52:55:0a:00:02:02 |
| Guest reservation | 10.0.2.15/24 | 52:54:00:12:34:56 |

## What exercises the device

After DHCP and three conflict probes the guest resolves the peer and
opens two independently granted sockets. When the file reader withholds
its first page credit, the host deletes the guest's Linux neighbor entry.
The next peer transmission requires a new ARP lookup.

Before [the lease responder](../../integrations/cathedral/lease.omg),
a trial stalled both transfers after this deletion. Linux repeated the
request and the supervisor returned 102. The [provider](../cathedral/service/pump.omg)
now answers a matching request from the current DHCP peer at most once
per 500 ms. It still services the application sockets in the same turn.
An uncertain device submission fails that turn. There is no automatic
resubmission. MAC and IP checks constrain this fixture and provide no
cryptographic authentication.

| Boot | Linux fault | Required application result |
| --- | --- | --- |
| `stream` | Forget guest MAC during transfer | Deliver two events, reopen the slow receive window, verify 8192 bytes and return 0 |
| `pressure` | Forget guest MAC and drop one DNS reply plus one slow TCP data packet | Retry DNS, dispatch only the first event, cancel at 256 consumed bytes, verify 8192 bytes and return 24 |

Inspect the printed work directory under `build/network-guest`. The
[peer checks](peer.mk) compare guest logs, nginx access records, DHCP
and DNS evidence, private firewall counters, packet checksums and
exported bodies. The pressure boot requires exactly one counted drop
per rule. Firewall bytes can reflect kernel packet aggregation before
the TAP. The capture alone cannot establish why a packet was absent.

The Linux sender sometimes waits before filling a sub-MSS window.
Require a window below 536 bytes before the fast FIN or reset, a zero
window while credit is withheld, and a reopening after both. Their
relative order can vary. The two applications must acknowledge
termination and release their independent accounts.

## IPv6 with a Linux router

Prepare the same private lab as the IPv4 run. Enable IPv6 in the child
namespace and use a dnsmasq build with router advertisement support.
Use an ip6tables frontend with the length and statistic matches. The
reference host provided these through `ip6tables-nft`. Its legacy
ip6tables frontend lacked the IPv6 filter table.

```bash
make -f examples/cathedral/Makefile check GUEST=sharing IP_VERSION=6
IP6TABLES=ip6tables-nft make -C "$NETWORK" -f examples/cathedral/Makefile tap GUEST=sharing IP_VERSION=6
```

The [stage recipe](../cathedral/Makefile) selects the reviewed
[`omega_app_step6` entry](main.omg) for this build while preserving the ELF
symbol, process roles, launch grants and resource limits. All three roles
use one fixed family. Applications cannot switch the family by changing
a DNS request. The default entry continues to use IPv4.

The Linux peer uses the same MAC as above, with link-local address
`fe80::2` and service address `2001:db8:1::2`. The namespace must have
only the `fe80::/64` and `2001:db8:1::/64` connected IPv6 routes on
`guest-tap` and no IPv4 routes. The isolated dnsmasq instance advertises
that single service prefix and answers AAAA questions.

1. [The provider](../cathedral/service/ipv6.omg) sends one Router
   Solicitation. It checks the router address, MAC, link scope and prefix
   before admitting an advertisement. A fixed lab interface identifier
   selects `2001:db8:1::15`. The guest sends a duplicate address detection
   probe and waits one second before installing the address.
2. [The service](../cathedral/service/question.omg) allows the exact
   `omega.invalid` AAAA question on this link. The supervisor checks the
   full 16-byte answer and a positive TTL before launching the reader.
   The two TCP destinations come from the provider's fixed profile.
3. During both transfers, [the pump](../cathedral/service/pump.omg)
   advances SLAAC lifetimes and accepts updates from the pinned router.
   When Linux forgets the guest it sends a Neighbor Solicitation. The
   [adapter](../../integrations/cathedral/slaac.omg) answers only on
   the expected scope, from a preferred address on the current on-link
   prefix and to a peer selected by the provider. The same 500 ms limit
   applies. An address or prefix loss stops work.
4. The two successful transfer scenarios use the same pressure, recovery
   and cleanup checks as IPv4. Two additional boots test refusal.

| Capture | Required outcome |
| --- | --- |
| [Stream](tap6-stream.pcap) | Both events and the entire delayed file, return 0 |
| [Pressure](tap6-pressure.pcap) | Lost DNS response and slow data packet, subscriber cancellation and full file, return 24 |
| [Refused](tap6-refused.pcap) | The answer points to `2001:db8:1::9`. No reader launch or TCP traffic, return 12 |
| [Conflict](tap6-conflict.pcap) | Linux already holds `2001:db8:1::15` and answers the DAD probe. The provider reports the duplicate and stops before DNS. Its status 2 reaches the supervisor as 102 |

Look for the guest MAC and the specific target when identifying the
probe. Linux and firmware may also emit their own control traffic on
the private link. This exercises a short-lived, directly attached peer
with a static interface identifier and a single approved prefix. It
does not test a routed uplink, privacy addresses, DHCPv6, fallback
between families or recovery after the only Router Solicitation is lost.

## Replay without a guest

From the Network root, use the [inspector](../../tools/inspect/).
The offline check verifies DHCP, DAD, DNS, ARP and NDP evidence,
slow-window closure and reopening, and exact complete entities.
It expects the interrupted subscription to produce exit 9 and no body.

```bash
make inspect
make -f examples/sharing/peer.mk replay
capture=examples/sharing/tap-pressure.pcap
build/inspect/inspect "$capture" --tsv arp.operation,arp.sender_ip,arp.target_ip --where arp
build/inspect/inspect "$capture" --follow 15 --sequence
capture=examples/sharing/tap6-pressure.pcap
build/inspect/inspect "$capture" --tsv icmp.type,eth.src,ndp.target.high,ndp.target.low --where ndp
build/inspect/inspect "$capture" --tsv dns.id,dns.answer.aaaa.high,dns.answer.aaaa.low --where dns
```

## IPv4 reference run

These [stream](tap-stream.pcap) and [pressure](tap-pressure.pcap)
captures came from this build. Packet numbers and firewall byte totals
describe that run. The checks permit timing and packetization differences.

| Component | Revision or SHA-256 |
| --- | --- |
| Network | `b7c6ca1093a749ade4a23a5445e9a615b5cec045` |
| Cathedral | `cca8bf49a568db15db102940f8e359f5017e2a3a` |
| Omega | `e1b53fc4de40737f5fd1a0b9bbd7af8f96fcf3e2` |
| Kernel | `19ffe4553c519b48fd018a4a689d5c902486d817aaf7e8d8716a1acaab6e3629` |
| Guest ELF (322928 bytes) | `c18a0313b8f866551fe344f9f8e341d9cba060448842bf567c91de798f6e7186` |
| Staged manifest | `63055fa307efafc02169808cbf3cf30761cb6a51edc5b348b9b7e400452ac320` |

The test used x86-64 Linux, QEMU 10.0.13 with TCG and Haswell, legacy
VirtIO with vhost and vnet headers disabled, dnsmasq 2.91, nginx 1.26.3
and TShark 4.4.19. The layout had 1056 pure Omega package edges.
The interpreter and native runs agreed on 32 adapter, 15 socket,
six guest service and seven credit tests.

| Boot | DNS queries → answer | Slow / fast SYN | ARP request → reply | Slow zero | Fast FIN or reset | Reopen → slow FIN |
| --- | --- | --- | --- | --- | --- | --- |
| Stream | 10 → 11 | 14 / 16 | 44 → 45 | 47 | FIN 56 | 60 → 77 |
| Pressure | 10, 11 → 12 | 15 / 17 | 45 → 46 | 48 | Reset 57 | 60 → 77 |

The pressure rules counted one UDP drop (75 bytes) and one TCP drop
(920 bytes). This covers only a directly attached, pinned IPv4 peer on
an isolated TAP. Hardware, bridges, relays, IPv6, external networks and
unsolicited neighbors are outside this run.

## IPv6 reference run

The four IPv6 captures use the same Cathedral, kernel, compiler and
peer tools as the IPv4 reference, with the following application build.
The platform stayed unchanged. All 1056 package edges, the platform
boundary, 32 adapter, 15 socket, seven service and seven credit comparisons
passed. All staged and artifact hashes were rechecked after the boots.

| Component | Revision or SHA-256 |
| --- | --- |
| Network | `22976058de5bc6fbb82ef6ab1bb60db530f272f7` |
| Guest ELF (355696 bytes) | `12a87d63b8610754d3c7c774af87fb502b38b8e9a6f660755fd1dd17e238706e` |
| Staged manifest | `884bbc7c92dc7626820e663f49b0bc20502208d2e120b220ef920e3509db7274` |

| Boot | DAD probe | DNS queries → answer | Slow / fast SYN | NS → NA after eviction | Slow zero | Fast FIN or reset | Reopen → slow FIN |
| --- | --- | --- | --- | --- | --- | --- | --- |
| stream | 9 | 12 → 13 | 16 / 18 | 44 → 45 | 55 | FIN 52 | 56 → 73 |
| pressure | 11 | 14, 15 → 16 | 19 / 21 | 50 → 51 | 53 | Reset 62 | 65 → 82 |

Pressure counted one UDP drop (107 bytes) and one TCP drop
(940 bytes) before the TAP. The refusal trace carries the
unexpected AAAA answer in packet 14. The conflict trace shows the
Linux advertisement for the tentative address in packet 11.
