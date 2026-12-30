# Direct Ethernet between Cathedral and Linux

Use [the sharing guest](README.md) with a Linux TAP when you need
Linux to see the guest's actual IP addresses, transport segments,
acknowledgements and resets. QEMU emulates the VirtIO NIC. Linux
terminates both TCP connections, dnsmasq supplies DHCP and DNS, and
nginx serves the synthetic HTTP resources.

## Run both boots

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
It must have exactly the connected IPv4 subnet route and no IPv6 route.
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


## Replay without a guest

From the Network root, use the [inspector](../../tools/inspect/).
The offline check verifies the DHCP and DNS sequences, ARP recovery,
slow-window closure and reopening, and exact complete entities.
It expects the interrupted subscription to produce exit 9 and no body.

```bash
make inspect
make -f examples/sharing/peer.mk replay
capture=examples/sharing/tap-pressure.pcap
build/inspect/inspect "$capture" --tsv arp.operation,arp.sender_ip,arp.target_ip --where arp
build/inspect/inspect "$capture" --follow 15 --sequence
```

## Reference run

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
