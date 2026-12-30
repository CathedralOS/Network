# Keep a TCP socket when an IPv6 router stops answering

[The transport policy](../../stack/transport/#two-ipv6-default-routers)
can retry one authorized IPv6 default after neighbor discovery fails.
The [station](handover.omg) keeps one connection open on the isolated
[router lab](routers.md). Both router identities keep advertising 1800
seconds. The host stops responding to the station's Neighbor Solicitations
and TCP writes on one interface, or on both. The test checks the next hop
on each packet and the bytes actually delivered.

## Replay without a device

From the Network root, run

```bash
make inspect
make -f tests/tcp_linux/routers.mk replay
build/inspect/inspect tests/tcp_linux/routers-silent.pcap --follow 18 --hex
build/inspect/inspect tests/tcp_linux/routers-neither.pcap --follow 18 --sequence
```

[The successful trace](routers-silent.pcap) contains one connection with
two four-byte retransmissions. [The failure trace](routers-neither.pcap)
ends without a FIN or reset. [The checks](handover.mk) compare packet
order, destinations, retransmitted sequence numbers, checksums and exact
payloads. No Router Advertisement may withdraw either route.

## Try it with Linux peers

Use the [same setup as TCP handover](handover.md#run-against-linux).
Only the live recipe needs TAP, private macvlans, dnsmasq, socat, dd,
dumpcap, TShark and ip6tables with IPv6 ICMP matching. From the Network
root, run

```bash
make inspect
IP6TABLES=ip6tables-nft make -f tests/tcp_linux/routers.mk silent
```

[The harness](routers.mk) verifies isolation in a fresh user and network
namespace for each run. Linux uses two private macvlan interfaces and a
single TCP service on loopback. A host route controls the Linux return
path. Drop rules match only the specified station and interfaces, with
ICMPv6 type 135 or the exact TCP tuple. Capture on TAP observes packets
before the namespace's input filter drops them. Inspect `drops.log`,
`station.log`, `routers.pcap` and `inspect.tsv.follow` in each printed
directory.

1. Open one socket with a four-byte send budget. Wait for `one\n` to
   be echoed and acknowledged, then install the drop rules.
2. The first confirmed mapping lasts two seconds. The station continues
   polling during the five-second neighbor delay. It sends three unicast
   solicitations at one-second intervals. A write of `two\n` starts
   250 ms after the first probe to keep TCP and discovery deadlines
   apart. The primary receives the first copy and one retry. Linux
   discards both.
3. [Resolution](../../stack/transport/routed.omg) checks the live routes
   and attempts fresh multicast discovery for the secondary. No new
   connection is opened.
4. In `silent`, Linux answers. The next TCP retry carries the same sequence
   and bytes via the secondary. Linux acknowledges sequence 1 after the
   wrap. The harness then lifts the drop rules. After the eight-second
   hold the station resolves the primary, sends `end\n` and closes.
5. In `neither`, Linux also drops three solicitations for the secondary.
   Both routers remain in the routing table. The provider returns
   `Unreachable`, releases four pending bytes and refuses a late write.
   No TCP packet goes through the secondary.

| Profile | Application writes | TCP payload on TAP | Repeated bytes | Echoed bytes |
| --- | --- | --- | --- | --- |
| silent | 12 | 20 | 8 | 12 |
| neither | 8 | 12 | 4 | 4 |

The station checks the 45-second deadline, one unchanged handle,
the service account and the terminal result. TShark independently checks
packet columns and retransmissions. The live run requires the exact
number of drops for each rule and zero capture drops. This exercises
a local loss policy against two addresses on the same Linux kernel.
It does not measure the behavior of a physical router, forwarding path,
or a peer whose TCP service fails while neighbor discovery still works.

## Reference run

Captured from [Network cdc822d](https://github.com/CathedralOS/Network/commit/cdc822d659e2498402d84b5913de957c2c1d90fc)
using the [TCP handover tool versions](handover.md#reference-run).
Both captures had zero reported drops. Removing one required frame at
a time produced 35 rejected copies. Replay also refused a copy of
the second trace with an extra ACK through the secondary.

| Profile | Frames | Observation |
| --- | --- | --- |
| Both | 16–22 | Primary discovery, handshake and first echo |
| silent | 26, 28, 32 | Three unanswered unicast probes. Frames 27 and 29 carry the dropped bytes |
| silent | 33–39 | Secondary discovered. Frame 35 retries `two\n`. Linux echoes one byte in 36 and three in 38, both with ACK 1 |
| silent | 40–47 | Fresh primary confirmation, last echo and FIN exchange. The station returns 0 |
| neither | 27, 29, 31 | Three unanswered probes. Frames 28 and 30 carry the dropped bytes |
| neither | 33–35 | Three unanswered multicast solicitations. No further TCP. The station returns 61 |
