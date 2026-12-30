# Packet evidence

From the [offline inspector](../../tools/inspect/), start in
[inspect.omg](inspect.omg) for field names, link selection and frame offsets.
Follow [IP and extensions](decode/internet.omg) into
[transport](decode/transport.omg) and [DNS or DHCP](decode/applications.omg).
Each layer appends fields through [evidence.omg](evidence.omg), which bounds
the report and clips child spans to their parent. Keep link decoding in
[link.omg](link.omg) and shared tree definitions in [layers.omg](layers.omg).

For payload minimization call [`headers.prefix`](headers.omg) with frame
bytes and the capture link type. The result is the length of the contiguous
fixed header prefix, from zero through 82 bytes. It makes no claim about
anonymity or checksum validity. See [capture output](../../tools/inspect/guides/captures.md#keep-fixed-headers)
for the treatment of lengths, options and metadata.

Use [mask.write](mask.omg) for a copy of the fixed headers with synthetic
IP addresses and cleared link identifiers. Keep a zero-initialized Table
and a matching zeroed array of SLOTS entries for the lifetime of one
export. Only emit the returned prefix. A zero length is valid for a
non-IP or short packet. Stop if `table.full` is set. The table contains
the original addresses, so keep it private. See [what is still visible](../../tools/inspect/guides/captures.md#mask-addresses).

Call `inspect(frame, link_type, original_length)` on one record. The returned
Report owns up to 64 numeric fields and no references into the capture.
Offsets start at the first byte of the frame. Add the capture record's offset
to locate a field in the file. Field IDs are stable, and `name(id)` provides
the query spelling. A repeated ID represents another occurrence in wire order.

The entry point accepts Ethernet II (1) including up to two VLAN tags, raw
IP (101), IPv4 (228), IPv6 (229), BSD NULL (0), LOOP (108), Linux cooked
SLL (113) and SLL2 (276). The IP lengths bound each transport.
The inspector does not reassemble traffic. UDP port 53 selects DNS and UDP port 5353 selects
multicast DNS by heuristic. Both set dns_by_port. Port 53 takes precedence. IPv4 UDP ports 67 and 68 together select
DHCPv4. The [extension adapter](extension.omg) handles otherwise unassigned
UDP ports 123, 443 and 3478 and supports [private observations](../dissector/). These
selections carry no authority or guarantee of intent.

| Field IDs | Evidence |
| --- | --- |
| 1–4 | MAC addresses, EtherType and VLAN TCI occurrences |
| 10–17 | IPv4 addresses, length, TTL, protocol, checksum and byte fragment offset |
| 20–24 | UDP ports, length and checksum |
| 30–38 | DNS header, questions, repeated answer types, TTLs and IN A values |
| 40–49 | IPv6 address halves in network order, payload length, hop limit, flow label, each Next Header byte and fragment metadata |
| 50–56 | ARP hardware and protocol types, operation and both address pairs |
| 60–67 | ICMPv4 or ICMPv6 type, code, checksum, echo fields, error detail and MTU |
| 70–79 | TCP ports, sequence and acknowledgment numbers, header length in bytes, flags, window, checksum and urgent pointer |
| 80–95 | DHCPv4 BOOTP addresses and transaction ID, message type, server identifier, requested IP, lease timers and first router, DNS server and subnet mask |
| 100 | NULL or LOOP address family |
| 101–106 | Linux cooked protocol, packet type, hardware type, address length, six-byte source address and SLL2 interface index |
| 110–118 | TCP declared payload length and individual FIN, SYN, RST, PSH, ACK, URG, ECE and CWR bits |
| 119–125 | TCP MSS, raw window scale shift, SACK permission, timestamp and echo, repeated SACK left and right edges |
| 130–135 | IPv4 header length, identification, DF and MF bits, DSCP and ECN |
| 140–143 | IPv6 traffic class, DSCP, ECN and Fragment header M bit |
| 144–148 | IPv6 Hop-by-Hop, Destination Options and Routing header lengths, routing type and segments left |
| 149–151 | Authentication Header payload length code, SPI and sequence number |
| 160–166 | DNS response, authoritative, truncated, recursion desired and available, authenticated and checking disabled flag bits |
| 167–170 | DNS opcode, base reply code, authority and additional section counts |
| 171–174 | DNS answer classes, data lengths and IN AAAA network-order high and low halves |
| 180–183 | Repeated VLAN ID, priority, drop eligible indicator and encapsulated EtherType |
| 200–212 | [NTPv4](../ntp/) first-byte flags, stratum, exponents, delay, dispersion, reference ID and four timestamps |
| 220–233 | [STUN](../stun/) message header, transaction ID, decoded IPv4 or IPv6 mapping, error and fingerprint status |
| 240–262 | ICMPv6 neighbor targets and flags, router advertisements, repeated ND options, MAC addresses, MTU and announced prefixes |
| 270–292 | ICMP error quote status, inner IP fields, initial transport bytes and RFC 4884 original length |
| 300–310 | IN HTTPS/SVCB priority, target span, keys, no-default-ALPN, port, address hints and ALPN/ECH lengths |
| 311–318 | Multicast flags and SRV, PTR and TXT metadata |
| 320–326, 330–336 | Authority and additional records including glue addresses |
| 340–350 | [QUIC](../quic/) long headers, version-dependent packet types, lengths and negotiation offers |
| 360–373 | [EDNS](decode/edns.omg) header, option ranges and selected metadata |
| 380–394 | [TURN](../stun/#turn) relay and peer addresses, lifetime, transport, requested family, DATA length and channel number |

For type 41 the legacy additional class and TTL fields show the raw wire
words. Use `dns.opt.udp_size`, `dns.opt.ext_rcode` (upper eight bits),
`dns.opt.version`, `dns.opt.do` and `dns.opt.reserved` to interpret them.
A size below 512 is shown as advertised. No cache lifetime applies.
Duplicate or misplaced OPT records and non-root owners are invalid.
Other versions expose only the header and return UNSUPPORTED.

For version zero, index `dns.opt.code` and `dns.opt.length` together in
wire order. The loop admits 16 options subject to the report field limit.
A malformed known option retains its code and length if framing succeeded.
`dns.opt.keepalive` is in 100 ms units. `dns.opt.error` is the extended
DNS error information code. For client subnets, only family and prefix
lengths are exposed. See [the comparisons](../../tests/differential/#edns-options).

Use `field(@report, id, occurrence)` for a stable ID and zero-based occurrence.
An absent field returns ID zero. Positions in the field array can change
when a decoder learns new fields. The IPv4 and IPv6 fragment offsets are
in bytes. A zero offset and zero M bit identify an atomic IPv6 fragment.
Option and routing lengths are in bytes. The AH payload length code is the
raw byte from the header, with total bytes equal to four times the code
plus eight. Reading its metadata provides no authentication.

OK describes these supported fields. It says nothing about omitted sections,
the trustworthiness of a sender or whether delivery should be permitted.
SHORT marks capture truncation. INVALID includes lengths that cannot fit a
complete supplied frame. FRAGMENT stops before transport decoding.
UNSUPPORTED stops at an unknown layer or profile. LIMIT includes frames
larger than 256 KiB and extension or option budget exhaustion.

UDP, TCP and ICMP checksum status values 1–4 mean absent (IPv4 UDP only),
valid, mismatch and unverified. The derived status points at the checksum
field. IPv4 checksum validity spans its header. If IPv6 routing is pending,
the inspector cannot know the final destination and returns unverified for
upper-layer checksums. IPv4 options are opaque, so the same precaution
applies to TCP and UDP there. A mismatch alone cannot distinguish damaged
traffic from a host capture taken before checksum offload.

Run `omega build --compare-tests --build-dir build/packet analysis/packet/build.omg`.
Fixtures exercise every shortened prefix of an 88-byte DNS frame, extension
and fragment gating, routed checksum uncertainty, dual-stack TCP and ICMP,
ARP and DHCP option offsets. The [CLI](../../tools/inspect/README.md)
projects these fields from local PCAP and PCAPNG files.

Conversation consumers can also read `report.transport`. A protocol of 6 or 17 identifies a decoded TCP or UDP header. Offset, header size, captured extent and declared extent are relative to the frame and exclude padding. Fragmented IP traffic stops before this stage. `vlan_stack` packs the tag count above two 12-bit VLAN IDs, with the outer tag in bits 12–23.

`report.fragmented` records a detected non-atomic IPv4 or IPv6 fragment.
`report.ip_offset` locates the IP header in that frame, including after
VLAN tags. The [offline inspector](../../tools/inspect/README.md) uses
these values to drive optional reassembly outside the packet decoder.

## Layer spans

Call `inspect_tree(frame, link_type, original_length)` to collect the same
fields and status with up to 20 [layer nodes](layers.omg). The ordinary
`inspect` entry point leaves `tree.count` at zero. Layer names come from
`layers.omg`'s `name(node)`.

The root is node 1. A nonzero parent refers to an earlier node, using
one-based numbering. Each node's `first_field` and `field_count` refer
directly to the zero-based `fields` array, excluding child fields. A node
covers the half-open frame range starting at `offset` and extending
`captured` bytes. Its `header` counts captured bytes of that layer's
header including any fields decoded in an invalid fixed prefix.
`declared` is meaningful only when `known` is true. A mismatch can indicate
truncation, invalid input or a header extending beyond the enclosing length.
Trust the bounded captured range when accessing the frame.

Ethernet and VLAN inherit the original frame size from their respective
starting positions. IP and UDP lengths exclude link padding. IPv6 extensions
nest in Next Header order, each enclosing the subsequent payload. TCP and
ICMP inherit their IP payload length. DNS and DHCP inherit the UDP payload
length. Questions and resource records are sibling ranges under DNS. A DNS answer's header ends at the start of its RDATA. The tree covers
the existing decoder profile and leaves opaque payloads uninterpreted.

## Link adapters

The [capture link decoder](link.omg) handles the NULL family in native
endian order and the LOOP family in network order. IPv4 is family 2.
IPv6 accepts family 10, 24, 28 or 30. Cooked headers carry an EtherType,
packet direction and hardware metadata. A six-byte link address can be
selected with a MAC literal. Other address lengths remain visible without
interpreting the address bytes. SLL2 supplies a device index, separate from
the PCAPNG interface ID. SLL1 lacks this information. VLAN tags carried
after the cooked header support the same two-tag depth as Ethernet.
Unknown protocols stop at the known fields.

A caller with an additional encapsulation decoder can pass the **whole**
frame to `inspect_payload(frame, original_length, payload_offset, ether_type)`.
This bypasses built-in link selection and adds a `custom` node for the
caller's header. IP, ARP or VLAN processing resumes at its payload without
rebasing the fields or losing the original capture length. Validate the
encapsulation and keep its own fields separately. The API neither probes
unknown headers nor runs third-party plugins.

## TCP flags and options

The eight named flags are numeric booleans on the flags byte. The combined
`tcp.flags` field retains all nine supported bits. `tcp.payload_length`
is the declared transport length minus the TCP header length, even for a
short capture with a valid data offset. It points to the data offset byte
and never authorizes a payload read. Option fields require a complete,
validated TCP header. Each SACK block emits its raw left and right sequence
edges in order. MSS and window scale are observed advertisements and imply
no negotiated connection state. A zero timestamp echo remains observable.

Use `MAX_FIELDS` when iterating packet observations. A field budget overrun
sets `overflow` and produces `LIMIT` with the earlier fields retained.

## DNS answers

`inspect_dns(bytes)` accepts a standalone DNS message of up to 65535
bytes, starting at its transaction ID. Pass the payload after removing
any transport framing. This uses the UDP DNS dissector with offsets
relative to the message, no transport fields and `dns_by_port=false`.

[Record dissection](decode/records.omg) handles up to eight questions
and eight resource records in total, in wire order. Budget checks can
stop earlier with `LIMIT` before a record would exceed the field or layer
budget. Each complete record has type, class, raw TTL and RDATA length.
For IN A and AAAA the address follows. An incorrect complete address length
is `INVALID`. A short record retains earlier records. Use tree ranges
to associate each address with its TTL.

| IDs | Meaning |
| --- | --- |
| 311–312 | Multicast DNS question unicast-response bit and record cache-flush bit |
| 313–318 | IN SRV priority, weight, port and encoded target length, PTR encoded target length, each TXT string length |
| 320–326 | Authority type, class, TTL, data length, A and AAAA high and low words |
| 330–336 | Additional type, class, TTL, data length, A and AAAA high and low words |

Authority and additional sections use their own field IDs and layer
names. Neither contributes to `dns.answer.a`. OPT uses its raw UDP payload
size and extended flags in the class and TTL slots. It contributes no
cache-flush bit. A multicast question's class and a multicast resource
class exclude the high bit. No incoming record installs a cache entry.

PTR and SRV target lengths count encoded bytes including compression
pointers. The [wire decoder](../../protocols/dns/service.omg) also
returns expanded names. A compressed SRV target requires multicast DNS.
A TXT length covers its single length octet. At most 16 strings per
record are reported. The field list omits TXT contents.

The authoritative, recursion available, authenticated and reply code
fields are specific to responses. The raw flags word is always available
on a complete header. The AD flag is a wire observation and carries no
validation. Only the four-bit base reply code is decoded. Authority and
additional sections contribute header counts only.

## Protocol presence and tags

`report.protocols` retains the set of layers visited even when tree
collection is disabled. Test a bit with `layers.omg`'s `mask(kind, extension)`.
For example, extension 43 with kind `EXTENSION` identifies an IPv6 Routing
header. This records a decoder visit. A short header can select a
protocol before any field is complete. Inspect status and fields for
stronger evidence.

VLAN fields follow the outer-to-inner order of tags over Ethernet or
Linux cooked headers. Each occurrence retains the raw TCI, the 12-bit
VLAN ID, three-bit priority, drop eligibility and next EtherType.
The innermost EtherType remains available in `eth.type` on Ethernet.

## IPv6 neighbor discovery

[The ICMPv6 handoff](decode/transport.omg) records type, code, checksum
and checksum status. [Neighbor discovery](decode/neighbors.omg) adds
the remaining bytes as an `ndp` child for types 133–136. It uses the
[same structural reader](../../protocols/ndp/fields.omg) as the strict
endpoint codecs. Invalid hop limit, nonzero code, an atomic fragment
header, impossible option extents and invalid prefix widths are reported
even when some fields remain readable. Non-atomic fragments stop before
transport decoding. Checksum status remains separate, including for
offloaded traffic. An observation never admits a neighbor or a route.

`ndp.option.length` counts eight-byte units. At most 32 options and 64
total packet fields can be retained. Type and length survive an incomplete
option body. Unknown options are skipped by their declared size. This
profile decodes Ethernet-sized link-layer options. Addresses are pairs of
network-order high and low words. The `ndp.target` and `ndp.prefix`
predicates accept IPv6 literals and CIDR prefixes. Router and prefix
lifetimes are seconds. Reachable and retransmission timers are milliseconds.

## Quoted datagrams in ICMP errors

[quotes.omg](decode/quotes.omg) emits a single `icmp.quote` child for the
quoted IP prefix following a recognized error envelope. The child owns
fields 270–291. Field 292, `icmp.original_length`, belongs to the outer
ICMP header and reports a nonzero RFC 4884 length in bytes. Bounds use
that length when present, the available ICMP payload, and the quoted IP
length. A contradictory or too-small nonzero length marks the quote
invalid. This reader does not interpret the extension objects.

`icmp.quote.status` uses the same codes as the frame and describes the
inner IP structure. A complete ICMP error commonly contains just a prefix,
so an outer OK with a SHORT quote is expected. It can still expose complete
fields from the first eight upper-layer bytes. `icmp.quote.hops` is TTL
or Hop Limit. `icmp.quote.length` includes the IP header. The protocol
number comes from the IPv4 Protocol octet or the last readable IPv6 Next
Header. An incomplete extension never supplies transport fields.

Inner transport values use distinct names and cannot set the frame's
transport, fragment, application or flow state. Non-atomic fragments stop
at IP. Nested error messages do not recurse. Observing addresses, sequence
numbers, echo IDs and MTUs provides no authentication or correlation to
local traffic. For validated feedback, see [path MTU](../../stack/pmtu/).

## HTTPS and SVCB answers

For IN answers of type 64 or 65, [service inspection](decode/services.omg)
places a `dns.svcb` node under the answer. The header covers priority and
the full target wire name, including the terminal root label. The
[shared codec](../../protocols/dns/svcb.omg) checks name and tuple framing
before parameter values are exposed. AliasMode keeps keys only. Unknown
parameters retain their keys. ECH remains opaque and contributes only its
two-byte length field. Each ALPN length covers its own one-byte prefix.
IPv4 hints repeat in wire order. Each IPv6 hint uses adjacent high and
low words. Hints never populate A or AAAA answer fields.

An invalid binding retains the enclosing answer evidence. A valid
binding can exhaust the 64-field budget, yielding a bounded prefix and
`limit`. Treat an omitted field as unavailable in either case. The
[display predicates](../query/README.md#dns-selection) compare target
and ALPN bytes in place.

## Comparing trees

[Difference](difference.omg) accepts two `inspect_tree` reports. Check
`Delta.valid` before reading `layers[..nodes]` or `fields[..count]`.
Each `Change` uses one-based slots into the source arrays, with zero for
a missing side. A full replacement fits in 40 layer and 128 field pairs.
The result owns slots only. Retain the reports for values and offsets.

Pair the nth occurrence of a protocol kind and extension across trees.
Within each paired layer, pair the nth occurrence of a field ID. This
keeps a TTL in one answer from matching the same value under another
answer. Changes include positions, owning layers, value or span changes,
and added or removed entries. A change in the number of repeated records
can shift later pairs. Matching is positional within each kind, with no
claim of DNS owner identity or transport causality.

The pure comparison covers observed layers and fields. The [command](../../tools/inspect/README.md#comparing-two-captures)
also checks link types, original lengths and every captured byte. Thus a
packet can differ while the tree evidence is unchanged.

## Explain a packet

Pass an ordinary or tree report to [diagnose](expert.omg). It returns
up to 12 findings in status and field order and counts any further
observations in `omitted`. Each finding carries a stable code, a numbered
severity and a copy of the evidence field. ID zero marks frame evidence.
The [inspector guide](../../tools/inspect/guides/packets.md#packet-diagnostics)
covers codes, byte offsets and the limits of checksum inference. The
[external schema tests](../../tests/schema/tests.omg) read the severity
numbers through reflection. No packet slice or host service is needed.

Call `tally` once per selected packet, including packets with no findings.
Start with zeroed Totals. The 16 counters are indexed by diagnostic code.
Slot zero is reserved. The [protobuf summary](../../tools/inspect/expert.proto)
emits the nonzero counters in code order.

## Align two sequences

[`alignment.find`](alignment.omg) accepts two ordered windows, each with up to
32 frames. Each frame describes its absolute offset, captured and original
lengths and link type. Pass the bytes beginning at the corresponding
window base. Missing or out-of-range spans never match. An invalid
window count returns an empty anchor. The implementation keeps a single
score row of 33 entries and checks equality against the original bytes.

The numbered `Anchor` reports the common subsequence length in this window
and the counts before the first exact pair. Check `common` before using
the skip counts. The [inspector](../../tools/inspect/guides/captures.md#compare-across-missing-packets)
handles refills, output and the policy for unpaired prefixes.
