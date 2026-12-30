# Inspect packets and reassemble fragments

[Inspector guide](../README.md) · [Exit codes](../README.md#exit-codes) · [Code paths](../views/README.md)

Start at [packet inspection](../../../analysis/packet/inspect.omg) for wire fields. [Fragment handling](../views/fragments.omg) associates evidence with the original records. Run commands from the Network root.

- [Packet diagnostics](#packet-diagnostics)
- [Protocol trees](#protocol-trees)
- [Cooked and loopback captures](#cooked-and-loopback-captures)
- [Fragment reassembly](#fragment-reassembly)
- [Decode applications on fragmented IP](#decode-applications-on-fragmented-ip)
- [TCP options and flags](#tcp-options-and-flags)
- [IPv6 neighbor discovery](#ipv6-neighbor-discovery)
- [ICMP errors and quoted flows](#icmp-errors-and-quoted-flows)
- [UDP extensions and NTP](#udp-extensions-and-ntp)
- [QUIC long headers](#quic-long-headers)

## Packet diagnostics

```sh
build/inspect/inspect tests/differential/mixed.pcap --expert
build/inspect/inspect tests/differential/dns-answers.pcap --expert --where 'dns.flags.response=true'
gzip -dc tests/differential/stalled.pcap.gz | build/inspect/inspect /dev/stdin --expert | jq 'select(.severity=="warning")'
```

Each `expert` row names a packet, section, interface, code and severity.
The optional field ID, name and value identify the evidence. For example,
packet 13 in the mixed trace has **two** checksum findings. The IPv4
validity field covers its 20-byte header starting at frame offset 14.
The UDP status field covers the two checksum bytes at offset 40.
Use `file_offset` (a decimal string) and `length` to locate either range
in the uncompressed input. Whole-frame problems use the available frame.
A short capture points just past the last available byte with length zero.

| Codes | Interpretation |
| --- | --- |
| 1–5 | Capture truncated, malformed frame, unsupported decode, IP fragment or decoder limit |
| 6, 15 | Checksum mismatch or exact match to a TCP or UDP pseudo-header sum |
| 7–8 | TCP reset or zero receive window outside SYN, FIN and RST |
| 9–12 | ICMP unreachable, time exceeded, packet too big or parameter problem. IPv4 fragmentation needed maps to packet too big. |
| 13–14 | DNS TC bit or nonzero four-bit response code. Check EDNS separately. |

**Error** means malformed input under the selected decoder. **Warning**
flags a condition worth investigating. **Note** includes expected events
such as name errors, fragments and likely checksum offload. Matching the
pseudo-header seed can be coincidental. Both checksum findings retain the
original mismatch status. Compare a receiver capture before attributing
damage to a network path. Use [stateful TCP analysis](tcp.md) for loss,
window changes and retransmissions.

`--where` selects packets before diagnosis. Use `frame.truncated=true`
to select short captures. A bare field checks its presence. On success,
`expert_count` groups emitted findings by code and `expert_summary` counts
selected packets, affected packets, emitted notes, warnings, errors and
omitted findings. The last two kinds appear only at EOF. Check the exit
status when reading a pipe. A damaged capture container can stop the scan
even when earlier records were valid.

### Select and export frames with findings

```sh
build/inspect/inspect tests/differential/mixed.pcap --tsv expert.count,expert.checksum --where 'expert.checksum>0'
build/inspect/inspect tests/differential/mixed.pcap --capture --where 'expert.warnings>0' >build/warnings.pcapng
build/inspect/inspect build/warnings.pcapng --expert
build/inspect/inspect tests/differential/mixed.pcap --interval 3 --sum expert.checksum,expert.too_big
```

The subset contains four packets with five warnings. It also contains their
original bytes. Treat it with the same care as the source capture.
[Diagnostic counts](../../../analysis/query/README.md#count-packet-findings)
select entire packets. The report includes every finding on those packets.
For example, `--expert --where 'expert.zero_window>0'` still shows any
checksum notes on the same frame. Filter the JSON rows by `name` to keep
only one kind.

## Protocol trees

Use [`--tree --protobuf`](protobuf.md#packet-trees) for binary output with exact integer timestamps and field values.

```sh
build/inspect/inspect tests/replay/dns.pcap --tree --where 'dns.answer.ttl >= 300'
```

`--tree` retains the packet metadata and all original fields, adding
`kind: "tree"` and a `layers` array. The optional display expression
still selects whole packets. Projection is disabled so the field indices
remain stable. Layer `id` and `parent` are one-based, with zero for the
root's parent. Each layer covers `captured` bytes from its frame-relative
`offset`. Its absolute `file_offset` is a decimal string for exact access
even beyond 2⁵³. An unknown declared length is null. `first_field` and
`field_count` select a zero-based range in the same row's fields array.
See [layer spans](../../../analysis/packet/README.md#layer-spans) for header
and length semantics.

The example's DNS answer node begins at frame byte 72, file byte 200.
It spans 16 bytes including 12 bytes of header. Its five fields start at
index 39. The TTL at index 41 occupies file bytes 206–209. No part of a
packet is interpolated into an unquoted label or emitted as raw text.

## Cooked and loopback captures

Linux `any` captures with SLL or SLL2 headers and BSD NULL/LOOP captures
are supported alongside Ethernet and raw IP. For example, select DNS
observations on a single SLL2 device in the synthetic multidevice capture.

```sh
build/inspect/inspect tests/differential/links.pcapng --tsv sll.interface_index,dns.id --where 'sll.interface_index=7 && sll.address=02:00:00:00:00:01'
```

The PCAPNG interface ID identifies a capture input. The SLL2 device
index identifies a device seen on that input. Conversations and fragments
also distinguish nonzero device indices, exported as `device_index`.

## Fragment reassembly

```sh
build/inspect/inspect tools/inspect/fixtures/fragments.pcapng --reassemble
build/inspect/inspect tools/inspect/fixtures/fragments.pcapng --where 'ipv4.flags.mf=true || ipv6.fragment_more=true'
build/inspect/inspect tools/inspect/fixtures/fragments.pcapng --reassemble --where 'dns.id=0x1234 && ipv6.destination.length=8'
```

Standalone `--reassemble` emits only IP fragment evidence and completed datagrams. Run
ordinary packet inspection separately for unfragmented traffic or original
wire bytes' field offsets. It does not combine with conversation tracking
or field projection.

With `--reassemble --where`, selection applies to **completed IP packets**
and includes their source spans. The predicate sees reconstructed bytes
from the IP header onward, including retained IPv6 extension headers.
The IPv6 Fragment header is removed and IPv4 fragment flags and offsets
are repaired before inspection. To select original fragment metadata,
omit `--reassemble`. To see pending fragments, rejection and timeout
events, omit `--where`. The last example selects completion packet 6 and
both contributors, packets 5 and 6.

- A `fragment` row reports the outcome of each detected non-atomic fragment
  and the absolute file position of its IP header. `first_fragment` is the
  packet with fragment offset zero, or zero if still unknown. Partial headers
  can prevent detection. A conflicting or rejected fragment has no decoded
  transport result.
- A `reassembled` row follows a completion. Its packet number is the record
  that completed the datagram. Its field offsets start at the reconstructed
  IP header. The status describes decoding of those reconstructed bytes.
- Each `fragment_source` maps a payload span at `offset` in the reconstructed
  packet to `ip_offset` bytes after the IP header in the indicated source
  packet. Find the source's `fragment` row and add `ip_file_offset` to locate
  those bytes. The initial IP prefix comes from `first_fragment` with
  [derived fields and removed headers](../../../stack/reassembly/README.md).
- A `fragment_end` row names the earliest packet of an unfinished or
  quarantined datagram on timeout, section change or end of file.

Each PCAPNG interface has a separate bounded table with up to four pending
datagrams. VLAN depth and IDs separate observation scopes. A datagram can
hold at most 64 payload spans and a 256-byte reconstructed header.
The [full profile](../../../stack/reassembly/README.md#choose-a-buffer-size)
supports up to 65,535 bytes for IPv4 including its header or 65,575
bytes for IPv6 including its fixed header. Per-protocol limits still
apply once the datagram is complete. The inspector reserves about
10.5 MiB for 32 interface tables only when reassembly is active.
The tables live off the stack. Compare both address families with
TShark using `make -f tests/differential/Makefile large-datagrams`.
Expiry is 60 seconds from first arrival. Within each section and interface
the clock uses elapsed capture time in whole milliseconds relative to its
first timestamp. Constant interface offsets cancel. Backward timestamps and
untimed arrivals leave the clock unchanged. The stream is never reordered.

The [13-packet synthetic capture](../fixtures/fragments.pcapng) splits DNS queries across
IPv4 and IPv6 fragments. It exercises two clocks, reversed arrival, an IPv4
duplicate, a timed-out datagram, backward time, IPv6 Destination Options,
overlap rejection, VLAN separation and two sections. The
[expected output](../fixtures/fragments.jsonl) has exactly three reconstructed DNS
queries at records 4, 6 and 8. A TShark 4.4.19 comparison also found valid
UDP checksums and DNS ID 4660 there. It additionally combined records
across interfaces at packet 2 and VLANs at packet 12. This inspector
deliberately keeps those observation domains separate.

## Decode applications on fragmented IP

Use `--reassemble` on text reports under `--decode`, `--timeline` or `--tcp`
to submit completed IPv4 and IPv6 datagrams to the same decoders as
ordinary packets. Put it after the projection or aggregate and before
`--reorder`, `--decoders`, `--flows` and `--where`. To keep the original
records use [whole-flow capture](captures.md#save-every-fragment-in-a-selected-flow).
Other binary exports, objects and follow modes reject this option.
Standalone [fragment reassembly](#fragment-reassembly) still provides each
source span and outcome.

After `make inspect`, generate the [mixed TCP and UDP fixtures](../../../tests/differential/application-fragments.awk)
and compare both address families against TShark.

```sh
make -f tests/differential/Makefile application-fragments
trace=build/differential/application-fragments/mixed-6
build/inspect/inspect "$trace" --timeline web:38080,dns:53 --reassemble --reorder
build/inspect/inspect "$trace" --decode http 38080 \
  --tsv tcp.stream,http.request.method,http.response.code,http.request_in \
  --reassemble --reorder --where '!frame.offset && frame.link_type=101'
```

The DNS datagram at packet 7 came from packets 3 and 7. The TCP segment
at packet 5 holds the end of an HTTP request and arrives before its
beginning at packet 8. The [TCP queue](reordering.md) releases it at 8,
when the GET becomes observable. The response at 10 links back to 8.

| Request row | Meaning |
| --- | --- |
| `packet=8` and `ip_sources=[6,8]` | The packet that closes the TCP gap and its accepted IP fragment sources in arrival order |
| `reorder_source=5` and `reorder_ip_sources=[4,5]` | The previously queued segment that finishes this message, plus its own IP fragments |

These JSON lists describe the immediate delivery and queued segment.
They omit retransmissions and exact duplicate fragments. A longer
application message may span additional segments. TSV keeps its normal
columns. Use the completion number to look up spans in the standalone
fragment report.

- The completing packet supplies the time, section, interface and
  `frame.number`. Stream identity retains VLAN and device scope. On
  reconstructed datagrams, `frame.length`, `frame.captured`, field offsets
  and byte searches refer to raw IP, `frame.link_type` is 101 and
  `frame.offset` is absent. Ordinary packets keep capture offsets.
  In this mode, assigning stream ranks when datagrams complete can
  change stream numbers compared with an ordinary scan.
- Interval clocks see every capture record. A service receives one
  packet per complete datagram. Its byte totals count the **physical
  completing frame** once, excluding earlier fragments. Use packet
  reports for whole-wire totals.
- The [same per-interface limits](#fragment-reassembly) apply before
  filtering, with at most two active datagrams per scoped sender.
  `ip_fragments`, `ip_reassembled` and `ip_duplicates` count observed
  fragments, successful datagrams and tolerated IPv4 duplicates.
  `ip_rejected` counts rejected fragments including `ip_overlaps`.
  `ip_expired` counts timed-out datagrams and `ip_pending` counts
  unfinished datagrams at section boundaries and EOF.
- Exit 9 flags rejected or incomplete evidence even when no row matched.
  Check `ip_first_gap` and `ip_first_rejected` for original packet numbers.
  Exhaustion takes precedence with exit 4, `ip_limits` and
  `ip_first_limit`. TSV reports errors through exit status. In JSON,
  these counters cover the entire scan, including fragments whose
  service cannot yet be identified.

## TCP options and flags

```sh
build/inspect/inspect tests/differential/tcp-options.pcap --tsv tcp.options.mss,tcp.options.window_scale,tcp.options.timestamp --where 'tcp.flags.syn=true && tcp.flags.ack=false && tcp.flags & 0xc0'
build/inspect/inspect tests/differential/tcp-options.pcap tcp.options.sack_left,tcp.options.sack_right
```

The first command selects the SYN and reports MSS 1460, raw window scale
shift 7 and timestamp 74565. The second command preserves both SACK
blocks on the ACK. Sequence coordinates and timestamps are raw wire
values. A bare named flag tests field presence. Compare it to `true` or
`false` to test its value.

## IPv6 neighbor discovery

```sh
build/inspect/inspect tests/differential/ndp.pcap --tree --where 'ndp && ndp.target=fe80::2'
build/inspect/inspect tests/differential/ndp.pcap --tsv ndp.mtu,ndp.prefix.valid --where 'ndp.prefix=2001:db8::/32 && ndp.prefix.autonomous=true'
```

[Neighbor and router discovery](../../../analysis/packet/) retain ICMPv6
checksum status and include repeated options in wire order. Presence
alone confers no trust in an advertisement.

## ICMP errors and quoted flows

Select a reported PMTU problem and examine the original flow's ports
without treating the error as a TCP or UDP packet.

```sh
build/inspect/inspect tests/differential/icmp-quotes.pcap --tsv icmp.mtu,icmp.quote.length,icmp.quote.udp.dst_port --where 'icmp.mtu && icmp.quote.status=short'
build/inspect/inspect tests/differential/icmp-quotes.pcap --tree --where 'icmp.quote.ipv4.dst=198.51.100.0/24 && icmp.quote.tcp.dst_port=443'
build/inspect/inspect tests/differential/icmp-quotes.pcap --where 'icmp.quote.ipv6.dst=2001:db8::53 && icmp.quote.echo.identifier=0x1234'
```

The [quote reader](../../../analysis/packet/README.md#quoted-datagrams-in-icmp-errors)
records one child with its own status. The shortened original datagram
inside a complete error can expose ports or an initial TCP sequence even
when `frame.status=ok` and `icmp.quote.status=short`. A bare
`icmp.quote` tests quote presence. Status accepts the same names as
`frame.status`. Address literals and prefixes are available on
`icmp.quote.ipv4.src`, `icmp.quote.ipv4.dst`, `icmp.quote.ipv6.src`
and `icmp.quote.ipv6.dst`.

## UDP extensions and NTP

The source-linked [NTPv4 observation](../../../analysis/ntp/) selects UDP port
123 after DNS and DHCPv4. Its fields appear in `--fields`, `--filters`,
packet rows, protocol trees and statistics. Timestamps are exact unsigned
32.32 words. Use decimal strings in JSON consumers to preserve precision.

```sh
build/inspect/inspect tests/differential/ntp.pcap --tree --where ntp
build/inspect/inspect tests/differential/ntp.pcap --tsv ntp.stratum,ntp.transmit --where 'ntp.mode==4 && ntp.stratum<16'
```

For another protocol, see the [UDP extension interface](../../../analysis/dissector/)
and its independent private decoder example. The CLI loads no external code.

The [STUN extension](../../../analysis/stun/) recognizes UDP port 3478 with
a modern STUN header. Query decoded address values even though their
evidence spans point to the encoded bytes. Use `stun.fingerprint_valid`
for the framing check only. It conveys no sender authentication.

```sh
build/inspect/inspect tests/differential/stun.pcap --tsv stun.mapped.port --where 'stun.mapped.ipv4=192.0.2.0/24 || stun.mapped.ipv6=2001:db8::/32'
```

## QUIC long headers

Use the [passive decoder](../../../analysis/quic/) to find coalesced
handshakes. The following query selects a v2 Handshake anywhere in the
datagram. The second version field gives the frame offset immediately
after the second packet's first byte.

```sh
build/inspect/inspect tests/differential/quic.pcap --tsv 'quic.version[1]@offset,quic.length,quic.packet_length,frame.status' --where 'quic.long.packet_type_v2=3'
```

The output retains the long-header evidence when a trailing short header
prevents further decoding. This mode has no connection keys or plaintext.

For individual headers, custom UDP ports and time to first server reply,
see [matching QUIC attempts](quic.md).
