# Offline packet inspector

Start in [main.omg](main.omg) for mode selection and the scan loop. Follow
[input.omg](input.omg) for record reads, [views](views/) for mode-specific
work and [output.omg](output.omg) for shared output. The
[packet inspector](../../analysis/packet/) owns field interpretation.
[Stream events](views/events/README.md) traces each `--decode` choice from
a TCP segment through the protocol decoder to filtering and output.
[Fixtures](fixtures/) pair synthetic inputs with expected exports.

Build the Linux x86-64 command from the Network root. Supply a local classic PCAP or PCAPNG file of any size representable by a 64-bit byte offset. Each line of standard output is one packet. An optional exact field name projects the fields on every packet. Repeated names preserve every occurrence in order. An absent field yields an empty array. Omitting the field or passing an empty string includes all available fields.

```sh
omega build --build-dir build/inspect tools/inspect/build.omg
build/inspect/inspect example.pcap
build/inspect/inspect example.pcapng dns.id
build/inspect/inspect --fields
build/inspect/inspect --filters
build/inspect/inspect tests/replay/dns.pcap --where dns.answer.ttl
build/inspect/inspect tests/replay/dns.pcap dns.answer.ttl --where udp.src_port=53
```

Use [capture metadata](#capture-metadata) to read interface drop counters,
packet annotations and section information separately.

The syntax is `inspect FILE [FIELD,... | --tsv FIELD,...] [--where EXPR]`. Run `inspect --fields` without a capture to list one JSON object per known field, for example `{"version":1,"id":20,"name":"udp.src_port"}`. Predicates use exact case-sensitive names. An unknown predicate name is an error. A bare name tests existence. See [expression semantics](../../analysis/query/README.md) for logical operators, numeric ranges, IP prefixes, MAC addresses, byte searches and bounded parser limits.

Packet selection precedes field projection. The last command above selects only packet 2, whose UDP source port is 53, and exports its DNS answer TTL of 300. Original packet numbers and byte offsets are preserved. No match yields an empty output stream with exit code zero.

Run `inspect --filters` without a capture to discover the full display
vocabulary in JSON Lines. Each row has a name, literal type, accepted
comparison operators, a `bare` flag indicating presence tests and
`tsv` indicating whether the name is usable as a column.
For [comparisons between fields](../../analysis/query/README.md#comparing-fields),
`field_operators` lists the operators that accept another field of the same type.
An `id` appears only on projectable numeric fields. Flag and status rows
also list named symbols. For example, `tcp` has an empty operator list
and supports bare use. `tcp.port` accepts unsigned comparisons while
`tcp.src_port` also has a field ID.

[Frame predicates](../../analysis/query/README.md#frame-metadata) also
select by packet number, file offset, interface, timestamp, truncation
and status. They work wherever `--where` is accepted and are separate
from projected fields in `--fields`. In `--reassemble`, packet number
and time identify the completing fragment. Length and status describe
the reconstructed IP packet.

```sh
build/inspect/inspect tests/differential/links.pcapng --tsv sll.interface_index --where 'frame.interface=3 && frame.number>=5 && frame.length>70'
build/inspect/inspect tools/inspect/fixtures/section-selection.pcapng --where 'frame.truncated=true && !frame.time_ticks'
build/inspect/inspect tools/inspect/fixtures/fragments.pcapng --reassemble --where 'frame.number=6 && frame.status=ok'
```

Select up to 16 comma-separated names. JSON preserves every selected occurrence in wire order. `--tsv` writes a header even when nothing matches. Its first column is the packet number. Subsequent columns follow the requested order, with decimal wire values, empty cells for missing fields and comma-separated repeated values. Include [metadata and span columns](#metadata-and-span-columns) for status and provenance. [Byte searches](../../analysis/query/README.md#byte-searches) select a frame, IP packet, transport segment, transport payload or DNS message. No matching bytes are exported.

```sh
build/inspect/inspect tests/replay/dns.pcap udp.src_port,dns.id --where 'ipv4.src=192.0.2.0/24 && frame.contains=6578616d706c65'
build/inspect/inspect tools/inspect/fixtures/objects.pcap --tsv tcp.seq --where 'tcp.payload contains "GET "'
build/inspect/inspect tests/differential/tcp-dns.pcap --decode dns 53 --tsv dns.id --where 'dns contains b0:01:81:80:00:01:00:01'
build/inspect/inspect tests/differential/mixed.pcap --tsv vlan.tci,tcp.seq --where 'ipv6.src=2001:db8::/32 && (tcp.seq || udp.src_port > 1024)'
```

Example output for the filtered synthetic query in [tests.omg](tests.omg)

```json
{"version":1,"packet":1,"section":0,"interface":0,"link_type":1,"offset":40,"captured":59,"original":59,"time":{"ticks":"1000002","resolution":6,"offset_seconds":"0"},"status":"ok","dns_by_port":true,"fields":[{"id":30,"name":"dns.id","offset":42,"length":2,"value":"4660"}]}
```

Packet numbers begin at one in file order. Section and interface IDs begin at zero. The packet starts at the top-level file offset. Each field gives its frame-relative offset and number of bytes. For the example, the DNS transaction ID occupies file bytes 82 and 83. A derived field can point to its contributing bytes. Numeric field values and 64-bit timestamps are decimal strings to preserve precision across JSON runtimes. Time is null for untimed packets. Units and offsets follow the [record model](../../analysis/capture/pcap/README.md).

Packet status describes the [dissector](../../analysis/packet/inspect.omg) result. For example, `ok` permits a reported bad IPv4 checksum. `dns_by_port` records whether port-based dispatch selected DNS. Ordinary output contains no raw payload bytes or strings from the capture. Addresses and other decoded metadata can still be sensitive.

## Conversations and TCP evidence

```sh
build/inspect/inspect tests/replay/dns.pcap --conversations
build/inspect/inspect tools/inspect/fixtures/export.pcap --conversations --where 'tcp.flags.syn=true && tcp.flags.ack=true'
build/inspect/inspect tools/inspect/fixtures/tcp.pcap --follow 1
build/inspect/inspect tools/inspect/fixtures/tcp.pcap --follow 1 --hex
```

`--conversations` groups observed TCP and UDP traffic across the entire capture. Each JSON row identifies one [conversation](../../analysis/conversations/) by its first packet number. Endpoints A and B are the first sender and recipient. IP addresses use two unsigned decimal strings in network order, with IPv4 in the low word. The VLAN stack encodes tag count, outer VLAN ID and inner VLAN ID at bit offsets 24, 12 and 0. Counts per sender include retransmissions. Captured and original sizes refer to frames, payload to captured transport data. The final summary reports skipped packets and packets excluded by the 4096-conversation bound. Check these counts for incomplete coverage.

With `--conversations --where EXPR`, one matching packet selects the whole
conversation. Both directions, timing, and `first` and `last` cover every
tracked packet so you can use `first` for follow. `first_match`,
`last_match` and `matched_packets` describe the selection. The summary
counts selected conversations and matching retained packets separately
from `tracked_conversations`, skipped and limited packets. Filtering does
not increase the table budget.

The `time` object records earliest and latest ticks, their span, and
backward steps among timed packets. The clock uses capture resolution and
offset as in the packet view. It is null when the clock is absent or
inconsistent. The `tcp` object records observed opening packets, FINs and
resets. A complete, ordered and timed handshake adds `syn_ack_delay_ticks`
and `initial_rtt_ticks` measured from the SYN to the SYN-ACK and final ACK
respectively. Missing packet IDs are zero. Timing estimates are null when
[the handshake checks](../../analysis/conversations/) fail.

`--follow FIRST` selects a TCP conversation by that first packet number, emits its conversation row and then two directional stream reports. The listing and ordinary follow read through EOF before emitting results. Follow accepts neither field projection nor a predicate. Use the same capture for both commands.

Each direction retains up to 4096 bytes of [TCP evidence](../../analysis/tcp/). Check the direction’s rejection counts and boundary conflicts before interpreting its spans. Span offsets start at the direction’s sequence base. Each span names the first contributing packet, with zero for a gap, and the first conflicting packet, with zero for none. Spans split at 512 bytes or a change in provenance. Disputed and missing ranges remain explicit. The synthetic [TCP capture](fixtures/tcp.pcap) has one missing byte, one disputed byte, a retransmission and one byte in the reverse direction.

**`--hex` exposes payload data.** Only use it on captures authorized for payload inspection. It adds lower-case hexadecimal data to observed spans and a second `alternative` string to disputed spans. Neither is present on a gap. See [expected output](fixtures/follow.jsonl) for the synthetic example.

## TCP sequence and ACK analysis

```sh
build/inspect/inspect tools/inspect/fixtures/export.pcap --follow 1 --sequence
tshark -n -r tools/inspect/fixtures/export.pcap -o tcp.relative_sequence_numbers:FALSE -T fields -e frame.number -e tcp.seq_raw -e tcp.nxtseq -e tcp.ack_raw -e tcp.analysis.acks_frame -e tcp.analysis.ack_rtt
```

This mode emits one `tcp_sequence` observation per selected segment in
capture order, then a `tcp_sequence_summary`. It never exports payload and
does not require a complete byte stream. Output can begin before EOF.
For example, packet 4 acknowledges packet 3 with raw ACK 106 and
`ack_rtt_ticks` equal to 1000000 at resolution 6. TShark reports 1 second.

`ahead` and `behind` describe starts relative to the prior sequence edge.
The distance includes any skipped sequence positions. A start below the
edge can reflect reordering or retransmission. `acks_packet` is zero when
no unambiguous cumulative ACK boundary matches. Samples use the original
clock resolution and remain null if timing is uncertain. `evicted_packet`
names an entry lost at the 64-boundary per-direction limit. `discarded`
counts timing candidates dropped for uncertainty. See
[sequence analysis](../../analysis/tcp/) for exact rules.

## Select packets by conversation

```sh
build/inspect/inspect tools/inspect/fixtures/application.pcap --conversations
build/inspect/inspect tools/inspect/fixtures/application.pcap --tsv tcp.src_port --where 'tcp.stream=1 && flow.reverse=true'
build/inspect/inspect tools/inspect/fixtures/application.pcap --capture --where 'flow.first=9' >build/tls.pcap
```

Use the row's `first` with `flow.first` or `--follow`. Use its `stream` with
`tcp.stream` or `udp.stream`, depending on the transport. The example
selects packets 10 and 14 from B, then exports all six frames of the same
conversation. Direction follows the first sender. `flow.reverse=false`
selects A to B. Bare `flow.reverse` matches both tracked directions.

The [filter index](views/selection.omg) numbers TCP and UDP independently
from zero in file order before packet selection. It uses the same
[identity rules](../../analysis/conversations/) as unfiltered listing.
Changing the capture, for example by exporting a subset, can renumber
streams. A filter using these keys allocates an additional 4096-entry
index only during the input scan. Untracked frames lack all four keys.
The CLI rejects these keys for `--reassemble`, which emits reconstructed
datagrams without a corresponding original transport observation.

If that index fills, the inspector continues matching retained flows.
It excludes every packet of an omitted flow even for negated expressions,
reports the omission on standard error and exits 4 after writing retained
results. Treat such output, including `--capture`, as incomplete.

## HTTP response objects

List a closed HTTP/1.1 conversation and extract the second response.

```sh
file=tools/inspect/fixtures/objects.pcap
build/inspect/inspect "$file" --follow 1 --objects
build/inspect/inspect "$file" --follow 1 --object 2 >build/body.bin
```

`--objects` emits one JSON row per final response, including zero-length
bodies and error statuses. Numbers start at one. Request offsets refer to
direction A and response offsets to B. The exclusive end includes wire
framing. Length and part count describe payload bytes only. The catalog
omits names and raw header values. When Content-Encoding is present,
`content_encoding` reports gzip, deflate, br, identity, unsupported or
conflict. Use only authorized inputs.

**`--object N` exports unredacted, untrusted bytes to standard output.**
Choose the output path yourself. Never run an exported object. This removes
chunk framing and trailers and preserves any content coding. Require
complete SYN-to-FIN coverage in both directions and successful parsing of
the entire [exchange](../../analysis/streams/#complete-http-objects).
A late hole disqualifies even the first response. A failed write can
leave partial output. Always check the exit status.

### Decode a stored representation

Use the optional Linux x86-64 build for gzip, zlib-wrapped deflate or
Brotli. Install libdeflate0 and libbrotli1. The ordinary inspector still
runs without either provider.

```sh
omega build --build-dir build/decoded tools/inspect/decoded.omg
file=tools/inspect/fixtures/encoded-http2.pcap
build/decoded/inspect_decoded "$file" --follow 1 --http2 --objects
build/decoded/inspect_decoded "$file" --follow 1 --http2 --decoded 3 >build/body.bin
```

For HTTP/1.1 omit `--http2`. The selected output is still untrusted.
`--decoded N` returns the original payload for identity or absent coding.
It accepts one complete compressed stream up to 256 KiB and up to 256 KiB
of output. It rejects concatenation, trailing junk, truncated streams,
unsupported lists, duplicate declarations and coding in trailers. No
decoded bytes are written until validation succeeds. A write failure
can still leave a partial file. Use `--object N` to recover stored bytes
even if the coding is unusable.

[Both builds](plan.omg) use the same indexing code. The
[standard build](build.omg) declines compression. The
[optional build](decoded.omg) selects the [native provider](inflate.omg).
Compare output with [TShark](../../tests/differential/encoded.md).

## Exit codes

| Exit | Meaning |
| --- | --- |
| 0 | All capture records processed. Inspect individual packet statuses. |
| 2 | Invalid arguments, path over 4096 bytes, field list over 512 bytes, name over 128 bytes or expression over 1024 bytes |
| 3 | File open, read or close failed |
| 4 | Record or block exceeds the 1 MiB window, offset overflow or another resource limit |
| 5 | Malformed, incomplete or unsupported capture |
| 6 | Export failed, including an output line over 16384 bytes |
| 8 | No observed TCP conversation starts at the given packet number |
| 9 | Requested binary TCP direction lacks complete, consistent sequence evidence |
| 10 | Unsupported, malformed or unpaired HTTP object stream |
| 11 | Requested object number absent from this exchange |
| 15 | Compressed output requested from the build without a decoder |
| 16 | Unsupported or conflicting content coding |
| 17 | Invalid or incomplete compressed representation |

Diagnostics go to standard error. A late error can leave earlier complete lines on standard output. Check the process exit code before treating a result as complete.

The host adapter reads the requested file and uses process arguments, process exit and standard streams. Omega’s current `Filesystem::open` signature also declares write and mutation authorities. The adapter uses the read-only open path and performs no file writes. Capture and analysis packages have no file or network access.

Run `omega build --compare-tests --build-dir build/inspect-tests tools/inspect/build.omg` for exact JSON projection and timestamp regression tests.

## Streaming larger captures

The inspector reads sequentially and retains a 1 MiB window. Each classic packet including its 16-byte header or each complete PCAPNG block must fit. Header, payload and block trailer splits across reads are handled by retaining an incomplete suffix. Previously emitted records are discarded. Positions, packet numbering, predicates, section boundaries and interface clocks survive refills. The packet dissector has a separate 262,144-byte frame budget and can report `limit`.

On Linux, `inspect /dev/stdin` can consume a finite, authorized offline capture from a pipe. The input must reach EOF for successful completion. The [streaming benchmark](../../tests/benchmarks/capture/) exercises inputs beyond the 32-bit offset range without storing them on disk.

## Fragment reassembly

```sh
build/inspect/inspect tools/inspect/fixtures/fragments.pcapng --reassemble
build/inspect/inspect tools/inspect/fixtures/fragments.pcapng --where 'ipv4.flags.mf=true || ipv6.fragment_more=true'
build/inspect/inspect tools/inspect/fixtures/fragments.pcapng --reassemble --where 'dns.id=0x1234 && ipv6.destination.length=8'
```

This mode emits only IP fragment evidence and completed datagrams. Run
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
  [derived fields and removed headers](../../stack/reassembly/README.md).
- A `fragment_end` row names the earliest packet of an unfinished or
  quarantined datagram on timeout, section change or end of file.

Each PCAPNG interface has a separate bounded table with up to four pending
datagrams. VLAN depth and IDs separate observation scopes. A datagram can
hold at most 64 payload spans totaling 4096 bytes and a 256-byte header.
Expiry is 60 seconds from first arrival. Within each section and interface
the clock uses elapsed capture time in whole milliseconds relative to its
first timestamp. Constant interface offsets cancel. Backward timestamps and
untimed arrivals leave the clock unchanged. The stream is never reordered.

The [13-packet synthetic capture](fixtures/fragments.pcapng) splits DNS queries across
IPv4 and IPv6 fragments. It exercises two clocks, reversed arrival, an IPv4
duplicate, a timed-out datagram, backward time, IPv6 Destination Options,
overlap rejection, VLAN separation and two sections. The
[expected output](fixtures/fragments.jsonl) has exactly three reconstructed DNS
queries at records 4, 6 and 8. A TShark 4.4.19 comparison also found valid
UDP checksums and DNS ID 4660 there. It additionally combined records
across interfaces at packet 2 and VLANs at packet 12. This inspector
deliberately keeps those observation domains separate.

## Protocol trees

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
See [layer spans](../../analysis/packet/README.md#layer-spans) for header
and length semantics.

The example's DNS answer node begins at frame byte 72, file byte 200.
It spans 16 bytes including 12 bytes of header. Its five fields start at
index 39. The TTL at index 41 occupies file bytes 206–209. No part of a
packet is interpolated into an unquoted label or emitted as raw text.

## Comparing two captures

```sh
build/inspect/inspect tests/replay/dns.pcap --capture --where frame.number=1 >build/first.pcap
build/inspect/inspect tests/replay/dns.pcap --compare build/first.pcap
```

The example reports packet 2 as removed. The last row has `same: 1`,
`changed: 0`, `removed: 1` and `added: 0`. In a script, require both
exit status zero and the final `kind: "comparison"` row. A difference
is a successful result. A malformed file can leave earlier rows on
standard output without a final summary.

This mode compares the nth packet in each input. It skips container
metadata, timestamps and interface IDs. Identical link type, original
length and captured bytes count as the same, including after a PCAPNG
rewrap. Compare aligned captures. An insertion can shift all subsequent
packet pairs. Only an unmatched tail counts as added or removed.

- A `packet_difference` row gives the packet number and each side's
  absolute file offset, link type and lengths. An unmatched tail has a
  null side and no detailed rows.
- Changed pairs also include both inspection statuses, the first differing
  frame-relative byte offset (`first_byte`) and the counts of following
  `layer_difference` and `field_difference` rows. For a prefix, the first
  byte is the shorter length. It is null for identical byte sequences.
- The [tree comparison](../../analysis/packet/README.md#comparing-trees)
  matches repeated fields within the same protocol occurrence. Each detail
  includes `before` and `after`, with null for missing evidence. Layer IDs
  are one-based and field indices are zero-based as in `--tree`. Field
  values are decimal strings. Unparsed bytes can change without producing
  a field row. No raw bytes are exported.

Both paths use independent 1 MiB read windows, with one packet available
from each at a time. No seek or full-file buffer is needed. Supply only
the second path after `--compare`. To compare selected traffic, prepare
aligned inputs with `--capture` first.

## Application framing while following TCP

```sh
build/inspect/inspect tools/inspect/fixtures/application.pcap --follow 1 --http
build/inspect/inspect tools/inspect/fixtures/application.pcap --follow 9 --tls
```

Each command emits the ordinary TCP conversation and span rows followed
by [application observations](../../analysis/streams/) for A and then B.
These modes and `--hex` are mutually exclusive. No raw header values,
URLs, TLS payloads or WebSocket payloads are exported.

`--http` assumes A is the HTTP/1.1 client. It pairs complete requests and
responses and reports recognized WebSocket frames after a candidate 101
upgrade. This does not verify the handshake. `--tls` reports complete
outer records and first-hello metadata. Neither mode guesses protocol or stream alignment
based on a port or content search.

The [synthetic capture](fixtures/application.pcap) has a split GET at packets 4
and 5, a 101 response, a masked WebSocket text frame and two server
frames. Its second conversation contains three TLS-shaped outer records
with synthetic contents. Every application row references its directional
stream `offset` and `length`. The packets containing the first and last
byte are `start_packet` and `end_packet`. Use the preceding TCP spans for
all intermediate contributions. A final `application_end` per direction
reports usable prefix and consumed lengths, transport boundary and parser
status. Always inspect these rows for gaps and rejected inputs.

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

## Capture statistics

```sh
build/inspect/inspect tests/differential/mixed.pcap --stats
build/inspect/inspect tests/replay/dns.pcap --stats --where dns.answer.ttl
```

`--stats` emits JSON Lines after a successful read through EOF. The first
example scans 15 packets, reports 1418 original bytes, two fragmented
packets and three packets with checksum mismatches. The second scans two
packets and selects one 88-byte DNS response.

- `capture_stats` separates scanned packet and byte totals from selected
  totals, dissection statuses, checksum mismatches and coverage limits.
  Capture truncation and a short dissection can overlap. Checksum mismatch
  counts can also overlap any status.
- Ten `size_stats` rows use inclusive original length ranges. The last
  starts at 5120 and has no upper bound. Empty ranges omit extrema.
- `interface_stats` rows include selected timing extrema in raw ticks, clock
  metadata and backward steps. Untimed groups omit timing extrema.
- `protocol_stats` rows use one-based IDs and parent references. Frame
  totals count each packet once per path. `span_bytes` covers all observed
  instances of the layer including its descendants. Divide original bytes
  by nonzero packet count for mean frame size.

Byte totals and clock values are decimal strings for exact export. See
[statistics](../../analysis/statistics/) for the bounded interface and
protocol tables, timestamp rules and interpretation of missing evidence.

## Binary TCP export

**These flags write captured payload bytes to standard output.** Use
authorized inputs and redirect output to a file. Never execute the bytes.

```sh
build/inspect/inspect tools/inspect/fixtures/export.pcap --follow 1 --raw-a >build/sent.bin
build/inspect/inspect tools/inspect/fixtures/export.pcap --follow 1 --raw-b >build/received.bin
```

The selected direction is the sender named `a` or `b` in the conversation
row. No JSON, header or extra newline is emitted. The example exports
five bytes `00 ff 41 42 0a` from A and one byte `52` from B.

Binary export waits for successful end of input and requires SYN through
FIN for the chosen direction, complete byte coverage, no disputed overlaps,
and no observed reset in either direction. Matching retransmissions can
fill a gap. Missing boundaries, contradictory data or an unfinished gap
cause exit 9 with no payload. A clean zero-byte direction can succeed.
A late output error can still leave partial bytes, so check the exit code.

The [complete observer](../../analysis/tcp/#complete-directional-export)
retains at most 1 MiB of directional payload plus a 128 KiB presence map.
Larger sequences return exit 4. The 4096-conversation table limit remains.
This mode inspects the same recognized TCP segments as ordinary follow.
It does not combine IP fragment reassembly, checksum enforcement or peer
acknowledgements. Any evidence lost before the transport header was
recognized is outside its observations.

## TCP and UDP endpoints

```sh
build/inspect/inspect tests/replay/dns.pcap --endpoints
build/inspect/inspect tests/replay/dns.pcap --endpoints --where dns.answer.ttl
```

`--endpoints` groups each transport address and port within a capture
scope. The JSON rows include first and last participating packet numbers,
a conversation count, and separate sent and received frame and payload
totals. Byte totals are decimal strings. The first example shows port 53
receiving 72 frame bytes and sending 88. The filter in the second example
selects only packet 2, so port 53 has no received bytes in that view.
Filtering occurs before grouping. Filtering out a connection's opening
or closing packets may affect inferred TCP tuple reuse.

The final `endpoint_summary` reports skipped and over-budget packets
among selected records. Up to 8192 endpoints can participate in the
4096 retained [conversations](../../analysis/conversations/). A nonzero
limited count means new conversations were omitted, which can also
reduce the reported traffic of already known endpoints.

## DNS questions and response times

```sh
build/inspect/inspect tests/replay/dns.pcap --dns
build/inspect/inspect tests/replay/dns.pcap --dns --where dns.answer.ttl
```

**This mode exports DNS question names.** Use it on captures authorized
for inspecting DNS metadata. It emits a JSON row for each packet selected
by the UDP port 53 heuristic. Case and label boundaries survive export.
Within a label only ASCII letters, digits, hyphen and underscore appear
literally. Other octets use a DNS backslash and three decimal digits after
JSON decoding. A dot inside a label becomes `\046`. Root is `.`.

A display filter selects rows after correlation. The second example
emits only response packet 2, paired with query 1, with a delay of six
ticks at decimal resolution 6, or six microseconds. `delta_ticks` is a
decimal string and is null without a timed, ordered, unique pair.
`backward` reports a timestamp below the highest prior DNS timestamp of
that interface. The capture timestamp offset cancels out.

`first` is the first DNS packet of the scoped UDP tuple. `status` describes
packet dissection. `outcome` describes question matching, including
ambiguity, incomplete evidence and unsupported cases. `request` is zero
without a unique match. Candidate, expiry and eviction IDs are original
packet numbers. `rcode` is the four-bit DNS header code. See the
[question correlator](../../analysis/dns/) for matching and history loss.
Each interface retains up to 16 outstanding questions for 30 seconds.
The capture retains up to 4096 observed DNS tuples. Further tuples emit
`limit` with a zero first packet. This mode does not include IP fragment
reassembly, TCP DNS or encrypted DNS transports.

## Filtered capture output

```sh
build/inspect/inspect tests/replay/dns.pcap --capture --where dns.answer.ttl >build/answers.pcap
tcpdump -nn -tt -r build/answers.pcap
build/inspect/inspect tests/differential/links.pcapng --capture --where 'sll.interface_index=7' >build/device.pcapng
tshark -n -r build/device.pcapng
```

**This mode writes binary capture data, including complete selected
payloads and capture metadata.** Use a new output file or a pipe. Shell
redirection to the input path would truncate it before inspection begins.
Check exit status before using the result. A late malformed record, short
input or write failure can leave an incomplete stream.

`--capture` preserves the input format. Classic PCAP copies the global
header and complete selected records byte for byte. PCAPNG retains all
sections and interfaces, preserving IDs, timestamps, signed offsets,
packet lengths, link types and copyable options. It sets section lengths
to unknown and drops standalone auxiliary blocks, including secrets and
stale interface statistics. See [packet subsets](../../analysis/capture/pcapng/#packet-subsets)
for option handling. Retained comments, interface details, unknown
options, padding and packet data can still contain sensitive information.

The predicate is optional. Without a predicate all packets are kept.
A zero-match result still contains the capture header and interface
descriptions. Packet numbers and byte offsets change with the output
layout. Readers using libpcap may require a single link type and snapshot
length across PCAPNG interfaces. Use TShark or inspect for mixed-link
captures.

The independent [section selection fixture](fixtures/section-selection.pcapng)
combines a big-endian Simple Packet and a little-endian Enhanced Packet,
declared section lengths, binary resolution, a negative seconds offset,
a packet comment, no-copy options and a synthetic secrets block. Filtering
for `frame.contains=450000` produces this [expected subset](fixtures/section-subset.pcapng).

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

## Query cleartext HTTP/2 across conversations

```sh
build/inspect/inspect tools/inspect/fixtures/http2.pcap --decode http2 38082 --tsv tcp.stream,http2.streamid,http2.headers.method,http2.headers.path --where 'http2.headers.method=="GET"'
build/inspect/inspect tools/inspect/fixtures/http2.pcap --decode http2 38082 --where 'http2.headers.status in {200..299} && flow.reverse=true'
```

Use the prior-knowledge server port. Each complete frame produces one
event on its completion packet. `http2.streamid` identifies the HTTP/2
stream within `tcp.stream`. `http2.length` includes the frame payload
and its padding. `http2.data.length` excludes padding and the pad length
octet. Offsets start at the TCP byte stream origin, including the
24-byte client magic. Frame numbers start at one per direction.

A HEADERS or PUSH_PROMISE block can span CONTINUATION frames. The last
fragment carries the decoded fields. `http2.headers.start_packet`
preserves the opening frame's first packet. `http2.hpack.status` is
0 for pending, 1 for decoded, 2 for invalid compression, 3 for a limit,
4 for unavailable compression history and 5 for a decoded but unsupported
or invalid HTTP section. Invalid compression disables subsequent header
decoding on that side. Later complete frames remain observable.
`http2.headers.trailer` marks a regular-only section. The streaming view
does not validate complete request and response lifetimes.

Only the requested TSV columns expose `http2.headers.authority` and
`http2.headers.path`. Their [escaping and privacy rules](#filter-or-export-host-sni-and-paths)
match Host and request paths. JSON output never includes these values.

As with HTTP/1.1, gaps and retransmitted data stop that direction. Up
to 48 active senders share the dissection pool. Each frame payload and
joined compressed header block must fit 16 KiB. An exhausted budget
causes exit 4. The JSON summary counts all frames and header blocks
before filtering. For complete TCP reassembly and validated response
bodies use [HTTP/2 object export](#http2-response-objects).

## HTTP/2 response objects

```sh
build/inspect/inspect tools/inspect/fixtures/http2.pcap --follow 1 --http2 --objects
build/inspect/inspect tools/inspect/fixtures/http2.pcap --follow 1 --http2 --object 2 >build/second.bin
```

Use a cleartext, prior-knowledge HTTP/2 connection with complete TCP
evidence including both FINs. The catalog lists objects in request order.
Select by the one-based `number`. The `stream` field is the HTTP/2 stream
ID. In the example, object 2 belongs to stream 15. Catalog offsets are
direction-relative, and the response interval may overlap other streams.

Binary export concatenates the selected response's unpadded DATA payloads
in wire order. It writes no headers, trailers or filenames. Content coding
is preserved. Only extract authorized evidence and treat the output as
untrusted binary data.

The inspector checks the whole exchange before emitting the first row or
byte. Missing peers, invalid frames or HPACK, inconsistent declared
lengths, resets and unsupported HTTP semantics reject the whole catalog.
See the [HTTP/2 object profile](../../analysis/streams/README.md#http2-object-catalog)
for limits and `--follow FIRST --full --http2` for frame diagnostics.

## HTTP/2 with prior knowledge

```sh
build/inspect/inspect tools/inspect/fixtures/http2.pcap --follow 1 --http2
```

Select a cleartext connection with client A and observed SYNs. Inspect the
frame type, stream ID, flags, unpadded content range, packet attribution
and per-direction stop reason. To isolate one request and its response,
pipe the output to `jq 'select(.kind=="http2" and .stream_id==13)'`.
Offsets are relative to the beginning of the corresponding TCP direction.
The application window is 4096 bytes and 32 frames per direction. The
[frame reader](../../protocols/http2/) preserves frame boundaries even
after an HPACK failure. At END_HEADERS check hpack for decoded, invalid,
limit or unavailable. Decoded summaries include field, indexed and
never-indexed counts, dynamic table occupancy and recognized methods or
status codes. Header names, paths and arbitrary values are omitted.

## DNS question and answer filters

```sh
build/inspect/inspect tests/differential/dns-answers.pcap --tsv dns.answer.type,dns.answer.ttl --where 'dns.qname=example.test && dns.answer.aaaa=2001:db8::/32'
build/inspect/inspect tests/differential/dns-answers.pcap --tree --where 'dns.qname_suffix=test && dns.rcode=3'
```

The first command selects a mixed-case question and projects the CNAME,
A and AAAA types and TTLs in wire order. The second selects the name-error
response. [DNS name predicates](../../analysis/query/README.md#dns-selection)
work on labels without printing names. The separate `--dns` view includes
names. Use `--tree` to associate each answer's fields or inspect partial
evidence and limits.

Select an HTTPS answer advertising h3 and inspect its address hints.

```sh
build/inspect/inspect tests/differential/svcb.pcap --tree --where 'dns.svcb.target=edge.fixture.test && dns.svcb.alpn=h3 && dns.svcb.ipv6_hint=2001:db8::/32'
build/inspect/inspect tests/differential/svcb.pcap --tsv dns.svcb.priority,dns.svcb.param.key,dns.svcb.port --where dns.svcb
```

The target and ALPN predicates compare captured bytes without printing
them. The tree exposes their lengths and spans. A hint carries no address
authorization, and an offered ALPN does not establish its use.

## Query DNS over TCP across conversations

```sh
build/inspect/inspect tests/differential/tcp-dns.pcap --decode dns 53 --where 'dns.qname=example.test && dns.response_to=4'
build/inspect/inspect tests/differential/tcp-dns.pcap --decode dns 53 --tsv tcp.stream,dns.id,dns.qtype,dns.tcp.offset,dns.tcp.start_packet,dns.response_to
```

Select a known plaintext DNS port. Each complete length-prefixed message
produces a separate event, even when several finish in the same packet.
The example's queries both finish in packet 4. Their replies finish in
packets 5 and 6 in reverse order. The first command selects only packet 6.
Correlation runs before filtering. JSON includes numeric metadata and a
`dns_tcp_summary`. It omits names and answer contents. Select answer
fields explicitly in TSV.

TCP and frame fields, including `frame.contains`, use the completion
packet. `dns contains` searches the whole reconstructed message, so it
can find bytes split between segments. DNS field offsets in TSV start
at the DNS ID, excluding the
two-byte prefix. For the stream position add `dns.tcp.offset` and 2.
`dns.tcp.length` excludes the prefix. The start packet and zero-based
stream offset identify its first byte. The message number starts at
one independently per direction.

`dns.response_to` identifies a unique matching query's completion
packet. `dns.tcp.correlation` codes are 1 query, 2 matched, 3 ambiguous,
4 unmatched, 5 incomplete, 6 unsupported, 7 invalid and 8 unavailable
history. `dns.tcp.matches` counts retained candidates. Use
`dns.tcp.status=ok` separately to test DNS dissection. This field uses
the same codes as packet status, numeric in JSON and symbolic in TSV.

The [streaming DNS profile](../../analysis/streams/README.md#streaming-dns-over-tcp)
requires an observed SYN and ordered TCP data per sender. Check the
summary for gaps, invalid lengths and capture cuts. Resource limits,
including lost history, return exit 4. For reordered segments in a
single conversation use the following mode.

## DNS over TCP

```sh
build/inspect/inspect tests/differential/tcp-dns.pcap --follow 1 --dns
```

Use this option for a known plaintext DNS conversation. It applies the
[bounded TCP stream profile](../../analysis/streams/README.md#dns-over-tcp)
to both directions. Each `tcp_dns` row describes one length-prefixed
message. The offset and length include the two prefix bytes. Payload
length excludes them. The row includes numeric header and first question
metadata. No name or RDATA is exported.

Rows are grouped by direction. Sort by `serial` to follow message delivery
order across directions. The example's two queries finish in packet 4
with serials 1 and 2. Responses arrive in reverse order. Their `request`
values are 2 and 1. Zero indicates no unique match. `ready_packet` can
be later than `end_packet` when a missing segment arrives out of order.
Check the separate `application_end` rows for gaps and parser stops.
For UDP, use `--dns` without `--follow`.

## Field value counts

```sh
build/inspect/inspect tests/differential/dns-answers.pcap --values dns.answer.ttl
build/inspect/inspect tests/differential/tcp-dns.pcap --decode dns 53 --values dns.qclass
build/inspect/inspect tests/differential/mqtt.pcap --decode mqtt 19883 --values mqtt.qos --where 'mqtt.topic="local/data"'
build/inspect/inspect example.pcap --values tcp.src_port --capacity 65536
```

Use `--values FIELD` to count one scalar column after selection. Inspect
`--filters` for `values:true`. Indices and span attributes work as in
TSV. Sensitive strings and exact epoch seconds are excluded. You can
still filter on them. Address fields can disclose sensitive metadata.

Each `field_value` has a decimal string value, occurrence count, row
count, distinct packet count and first and last packet numbers. Status
and HTTP method columns also include their symbolic value. Rows count
selected packets, or selected completed events under `--decode`. In the
second example four questions occur across three completion packets.
An event projection of a frame field counts that frame again for each
selected event. A repeated wire value counts once per occurrence.

Output is sorted by descending occurrences with ties in encounter order.
`field_summary` reports selected rows, distinct packets, rows with and
without evidence, total occurrences, retained value count and omitted
occurrences. A stream's normal protocol summary follows. Empty selections
still produce summaries. By default the first 256 distinct values keep their counts.
New values above capacity increment `omitted_occurrences` and lead to exit
4. A saturated occurrence counter also returns 4. See the
[statistics package](../../analysis/statistics/README.md#value-distributions).

To choose a different limit, place `--capacity N` immediately after
`--values FIELD` and before any `--where`. Both packet and `--decode`
views accept 1 to 1,048,576 values. Only this option requests additional
OS pages. It budgets 80 bytes per distinct value on Linux x86-64, rounded
to whole pages, up to 80 MiB. Allocation failure returns exit 4 before
reading the capture. The inspector releases the pages after success or
failure. Conversation and stream limits are independent. See the
[million-value test](../../tests/benchmarks/capture/README.md#field-value-capacity).

## Traffic intervals

```sh
build/inspect/inspect tests/differential/tcp-dns.pcap --interval 3 --where 'tcp.payload_length>0'
build/inspect/inspect tools/inspect/fixtures/fragments.pcapng --interval 5
```

`--interval SECONDS` counts packets, captured and original bytes,
truncations and length extrema per section, interface and device.
Supply a positive whole number of seconds. Bin zero starts at the first
timed packet in each scope before filtering. The first example produces
one packet and 41 bytes in bin zero, then three packets and 263 bytes in
bin one. The empty last bin has no row.

An `interval` row uses the exact raw `origin` timestamp, resolution and
clock offset. Its signed decimal `index` counts intervals from that origin.
The left boundary is included. No capture timestamp implies a null index.
Packet order need not match timestamp order. Add `late:true` rows into
the corresponding signed bin when grouping results. They can also be
the only observation in a bin. The second example includes a late packet
in bin 11 of the binary-resolution interface.

The final `interval_summary` covers all selected packets. Check `omitted`
and `saturated` before reporting totals. See the
[streaming model](../../analysis/statistics/README.md#streaming-intervals)
for the 64-clock bound and exact grouping rules.

## Protocol and endpoint filters

```sh
build/inspect/inspect tests/differential/mixed.pcap --tsv vlan.id,vlan.priority --where 'eth && vlan && tcp.port=51201 && ipv6.addr=2001:db8::/32'
build/inspect/inspect tests/differential/ipv6-options.pcap --tree --where 'ipv6.fragment || ipv6.routing || ipv6.authentication'
```

The first command selects packet 3 with VLAN IDs 813 and 288 and
priorities 3 and 5. Tags appear outermost first. The second selects
three distinct extension headers. Layer names and either-endpoint aliases
are [display predicates](../../analysis/query/README.md#protocol-presence-and-either-endpoint).
Use `--fields` for numeric projection names.

## Filter or export Host, SNI and paths

```sh
build/inspect/inspect tools/inspect/fixtures/hello.pcap --decode tls 38443 --where 'tls.handshake.extensions_server_name=="fixture.test"'
build/inspect/inspect tools/inspect/fixtures/objects.pcap --decode http 38080 --tsv http.host,http.request.uri.path --where 'http.request.uri.path!=/part'
```

These three fields have `sensitive:true` in `--filters`. A predicate
can use them without exporting their contents. JSON Lines never emits
them. Explicit TSV columns reveal the observed strings. Use this on
authorized captures and protect the output and command history. Host
names and paths may identify people or contain secrets.

SNI is the visible ClientHello name. HTTP Host preserves an explicit
port. Both compare with ASCII case folding. Path comparison is exact,
with percent escapes preserved. Paths include the leading slash and
exclude query strings and fragments. An absent field produces an empty
cell. See [string predicates](../../analysis/query/README.md#sensitive-string-predicates)
for quoting and equality rules.

The TSV encoding uses `\xHH` byte escapes for whitespace, control and
non-ASCII bytes, quotes, backslashes and a leading `=`, `+`, `-` or
`@`. This keeps each value in a single cell. Oversize rows fail with
exit 6. Treat decoded bytes as untrusted data.

## Query HTTP/1.1 across conversations

```sh
build/inspect/inspect tools/inspect/fixtures/objects.pcap --decode http 38080 --tsv tcp.stream,http.request.method,http.response.code,http.request_in,http.body_length
build/inspect/inspect tools/inspect/fixtures/objects.pcap --decode http 38080 --where 'http.response.request_method=="GET" && http.chunked=true'
```

`--decode http PORT` treats the chosen port as the server endpoint.
Use distinct client and server ports. HTTP uses the same TCP continuity
and packet numbering rules as [TLS](#query-tls-across-conversations).
Each complete request or response produces one event. A close-delimited
body completes on the server FIN. TCP data following a successful CONNECT
or 101 response belongs to the next protocol and ends HTTP inspection.

Discover columns with `--filters` under `"scope":"http"`. Use
`http.request` and `http.response` to select either side. Method comparisons
are case-sensitive. Known methods use constant names such as `GET`,
`HEAD` and `POST`. The `other` symbol covers unrecognized tokens. A
response can match the paired `http.response.request_method` and the
`http.request_in` completion packet. Request numbers start at one per
connection. An interim response preserves the request number. For an
early 100 Continue, `http.request_in` is absent until the request completes.

`http.length` includes all framing. `http.header_length` includes the
terminating blank line. `http.content_length` is the declared field
when present. `http.body_length` counts payload bytes without chunk
boundaries or trailers. `http.field_count` includes trailers. A HEAD
response can declare a nonzero length while carrying no body. No raw
URLs, unknown method tokens or message bodies are exported. Host and path require the explicit TSV columns above.

JSON Lines ends with `http_summary`. Check `pending` for requests
without final responses, `unpaired` for responses lacking request
context, and `handoff` for directions that switched protocols. Counts
include all observed messages before filtering. TSV contains only
the selected message rows.

This profile uses the [strict HTTP/1.1 parser](../../protocols/http/).
It supports eight outstanding completed requests per connection, 24
active message slots across all flows, and 32 KiB per header section or
complete chunked message. Fixed and close-delimited bodies can reach
1 MiB. A resource limit ends that direction and causes exit 4. A
response before a completed request requires validated request headers
and an informational status. Traffic is never decrypted.

## Query TLS across conversations

```sh
build/inspect/inspect tools/inspect/fixtures/hello.pcap --decode tls 38443 --where 'tls.handshake.type=1 && tls.handshake.alpn_h2=true'
build/inspect/inspect tools/inspect/fixtures/hello.pcap --decode tls 38443 --tsv tcp.stream,tls.handshake.type,tls.handshake.length,tls.handshake.ciphersuite --where 'tls.handshake.type in {1,2}'
```

`--decode tls PORT` examines TCP conversations with either endpoint on
the specified port, in one pass. Select a port from 1 to 65535. Profiles
are explicit. The normal packet reports and `--fields` stay independent.
Discover derived columns in `--filters` under `"scope":"tls"`.

Each complete outer record supplies one event. A packet can complete many
records. The packet number, timestamp, TCP fields and byte searches refer
to the completing packet. `tls.record.start_packet` identifies the first
header byte. Record numbers start at one per direction, offsets start at
zero, lengths omit the five-byte header and versions are the legacy
header values. Filters run after dissection and preserve the original
`tcp.stream`, `flow.first` and `flow.reverse` assignments.

When the first records carry an observable ClientHello or ServerHello,
the completing event exposes the first hello's type, length excluding
its four-byte header, legacy version, counts and flags. Only ServerHello
reports a selected ciphersuite. The offered version flags reflect explicit
supported_versions entries. Use `tls.handshake.start_packet` and
`tls.handshake.records` for a hello spanning multiple records. Status 1
means parsed, 2 needs another record, 3 invalid, 4 limited, 5 another
message. Later handshakes and encrypted contents are outside this view.
SNI requires an explicit TSV column. Certificates, keys and raw payloads are omitted.

JSON Lines ends with an unfiltered `tls_summary` including the selected
event count and per-direction outcomes. TSV emits selected rows only.
Check the JSON summary for evidence gaps. The streaming decoder needs a
SYN in each direction and contiguous payload sequence numbers. It stops
that direction at gaps, retransmitted or overlapping data, short captures,
invalid or unsupported record headers. Reset ends both active directions.
Open means no FIN at a record boundary. Partial means an unfinished
record or hello. Earlier events remain visible. For reordering within
the [bounded follow limits](#longer-tls-and-http2-streams), try
`--follow FIRST --full --tls`.

Storage covers 4096 TCP/UDP conversations across all ports with the same
interface and VLAN scoping as flow filters. Up to 64 first hellos may be
pending at once, each bounded by 4096 bytes and 32 records. Table or
hello limits cause exit 4 after any available evidence. Outer records
use the unknown TLS profile and stream past payloads without retaining
them. The [capture benchmark](../../tests/benchmarks/capture/) exercises one
direction beyond 4 GiB.

## Visible TLS handshake metadata

Run `build/inspect/inspect tools/inspect/fixtures/hello.pcap --follow 1 --tls`
for TLS 1.3 or change 1 to 14 for TLS 1.2. The first handshake record in
each direction can include a hello summary. Check hello for complete,
incomplete, invalid, limit or other before consuming fields. A hello can
span several records. hello_end is the exclusive TCP offset and
hello_end_packet is the final contributing packet.

The TLS 1.3 example carries the legacy version 771 and the supported
version 772. ALPN flags and offered versions report only the extensions
visible in the hello. TLS 1.3 carries server ALPN in encrypted extensions,
so its absence here says nothing about the selected protocol. The inspector
reports SNI length without printing the host, session ID or random bytes.

## UDP extensions and NTP

The source-linked [NTPv4 observation](../../analysis/ntp/) selects UDP port
123 after DNS and DHCPv4. Its fields appear in `--fields`, `--filters`,
packet rows, protocol trees and statistics. Timestamps are exact unsigned
32.32 words. Use decimal strings in JSON consumers to preserve precision.

```sh
build/inspect/inspect tests/differential/ntp.pcap --tree --where ntp
build/inspect/inspect tests/differential/ntp.pcap --tsv ntp.stratum,ntp.transmit --where 'ntp.mode==4 && ntp.stratum<16'
```

For another protocol, see the [UDP extension interface](../../analysis/dissector/)
and its independent private decoder example. The CLI loads no external code.

The [STUN extension](../../analysis/stun/) recognizes UDP port 3478 with
a modern STUN header. Query decoded address values even though their
evidence spans point to the encoded bytes. Use `stun.fingerprint_valid`
for the framing check only. It conveys no sender authentication.

```sh
build/inspect/inspect tests/differential/stun.pcap --tsv stun.mapped.port --where 'stun.mapped.ipv4=192.0.2.0/24 || stun.mapped.ipv6=2001:db8::/32'
```

## Inspector stack checks

The CLI allocates its 4096 timing entries only for `--conversations`
and its 32 fragment domains only for `--reassemble`. The 1 MiB input
window expires before aggregate output and HTTP object indexing.
Raw TCP extraction and HTTP objects keep separate directional scratch
buffers. On Linux, `make inspect` checks conversation listing, endpoint
summaries, raw extraction and HTTP objects with a 6144 KiB stack. Run
`make -f tests/benchmarks/capture/Makefile check` for the full-table case on
the same stack budget. The [HTTP/2 comparison](../../tests/differential/http2-objects.mk)
checks both object listing and extraction at 5632 KiB for additional
headroom. This checks those fixtures and the tested native
build. Other targets, compiler versions or deeper callers may need more.

## IPv6 neighbor discovery

```sh
build/inspect/inspect tests/differential/ndp.pcap --tree --where 'ndp && ndp.target=fe80::2'
build/inspect/inspect tests/differential/ndp.pcap --tsv ndp.mtu,ndp.prefix.valid --where 'ndp.prefix=2001:db8::/32 && ndp.prefix.autonomous=true'
```

[Neighbor and router discovery](../../analysis/packet/) retain ICMPv6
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

The [quote reader](../../analysis/packet/README.md#quoted-datagrams-in-icmp-errors)
records one child with its own status. The shortened original datagram
inside a complete error can expose ports or an initial TCP sequence even
when `frame.status=ok` and `icmp.quote.status=short`. A bare
`icmp.quote` tests quote presence. Status accepts the same names as
`frame.status`. Address literals and prefixes are available on
`icmp.quote.ipv4.src`, `icmp.quote.ipv4.dst`, `icmp.quote.ipv6.src`
and `icmp.quote.ipv6.dst`.

## Combining typed filters

Use a field, index or aggregate on both sides of a comparison. The
first example finds the first observed packet of each conversation.
The second finds DNS responses whose answer TTLs differ.

```sh
build/inspect/inspect tests/differential/mixed.pcap --tsv flow.first --where 'frame.number == flow.first'
build/inspect/inspect tests/differential/dns-answers.pcap --tsv dns.answer.ttl --where 'max(dns.answer.ttl) > min(dns.answer.ttl)'
```

`--filters` lists `in` for fields that accept sets. Use lowercase
`not`, `and`, `or` or their symbolic equivalents. Group terms with
parentheses. [Typed membership](../../analysis/query/README.md#combining-filters-and-testing-membership)
supports single values, CIDRs and inclusive ranges. A range matches one
field occurrence, including on repeated fields and endpoint aliases.

```sh
build/inspect/inspect tests/differential/mixed.pcap --tsv udp.src_port,tcp.src_port --where '(udp.port in {53,67..70} or tcp.port in {80,443,51200..51300}) and not frame.number in {1..2,10}'
build/inspect/inspect tests/differential/mixed.pcap --where 'frame.number in {1,3..8} and (ipv4.src in {192.0.2.0/24,198.51.100.0/24} or ipv6.src in {2001:db8::/32,::1})'
```

## Metadata and span columns

Use `--tsv` to put packet data and selected context on the same row.

```sh
build/inspect/inspect tools/inspect/fixtures/application.pcap --tsv flow.first,flow.reverse,tcp.stream,tcp.src_port --where 'frame.number>=9'
build/inspect/inspect tests/differential/dns-answers.pcap --tsv 'frame.offset,dns.answer.ttl@count,dns.answer.ttl[1],dns.answer.ttl[1]@offset,dns.answer.ttl@length'
build/inspect/inspect tools/inspect/fixtures/section-selection.pcapng --tsv frame.section,frame.interface,frame.offset,frame.time_ticks,frame.resolution,frame.status
```

All frame and flow metadata names with `tsv:true` in `--filters` can
be selected. Missing values are empty, including absent clocks and
the other transport's stream ID. A zero stream ID is valid.
`frame.status` uses the lower-case status name. Boolean metadata uses
1 and 0. Raw timestamp ticks and resolution codes remain available. JSON
also includes the signed seconds offset.

Use the derived `frame.time_epoch` column and predicate for
[exact Unix seconds](../../analysis/capture/pcapng/README.md#decimal-epoch-seconds)
across interfaces sharing a common clock.

```sh
build/inspect/inspect tools/segments/fixtures/nano.pcap --tsv frame.time_epoch --where 'frame.time_epoch>=1.000123 && frame.time_epoch<2'
build/inspect/inspect tools/inspect/fixtures/section-selection.pcapng --tsv frame.time_epoch,frame.time_ticks,frame.resolution
```

The first command selects packets 2 and 3, one nanosecond apart. In the
second example packet 1 has no clock and gets an empty cell. Packet 2
has 66,051 binary ticks at 2⁻¹⁰ s each and a −8 s offset. The result
is exactly `56.5029296875`. Output retains sub-nanosecond digits.
Use `!frame.time_epoch` to select untimed packets.

Flow columns alone enable the unfiltered conversation index. A combined
flow filter and projection share a single observation per packet. The
4096-conversation limit and exit 4 apply to both. An untracked over-limit
flow contributes no output row.

| Wire-column form | Result |
| --- | --- |
| `dns.answer.ttl` | Every occurrence, in report order |
| `dns.answer.ttl[1]` | The second occurrence, or empty |
| `dns.answer.ttl@count` | Total occurrences, including zero |
| `dns.answer.ttl@offset` | Comma-separated offsets relative to the frame |
| `dns.answer.ttl[1]@length` | Wire length in bytes of the second occurrence |

Occurrence indices use decimal 0–63 without leading zeros. Offset and
length accept an optional index. Count has no index. Add `frame.offset`
to a wire offset to locate the first byte in the input file. Fields can
share bytes. The projection exports coordinates and values without reading
data outside the captured prefix.

The same coordinates work in `--where`. Select the second answer
only when a packet has exactly three reported TTLs.

```sh
build/inspect/inspect tests/differential/dns-answers.pcap --tsv 'dns.answer.ttl[1],dns.answer.ttl[1]@offset' --where 'count(dns.answer.ttl)=3 && dns.answer.ttl[1]=300'
build/inspect/inspect tests/differential/dns-answers.pcap --tsv dns.answer.ttl --where 'all dns.answer.ttl>=120 && max(dns.answer.ttl)==600'
```

The first example returns packet 1, TTL 300 at byte 96. The second
reports all three TTLs. Discover functions, attributes and quantifiers
with `--filters`. See [repeated wire fields](../../analysis/query/README.md#repeated-wire-fields)
for missing values and type restrictions. In DNS over TCP mode, DNS
wire offsets start at the message ID and cannot be added to the
completion packet's file offset.

## Query MQTT 3.1.1 across conversations

```sh
build/inspect/inspect tests/differential/mqtt.pcap --decode mqtt 19883 --where 'mqtt.topic="local/data" && mqtt.qos=2 && mqtt.client=true'
build/inspect/inspect tests/differential/mqtt.pcap --decode mqtt 19883 --tsv tcp.stream,mqtt.msgtype,mqtt.msgid,mqtt.qos,mqtt.topic_len,mqtt.msg_length
```

Choose a known plaintext broker port. Observe one event per MQTT control
packet, independently of TCP segment boundaries. The first example
selects one client publication in packet 16. The second lists 23 control
packets covering all 14 types. `mqtt.len` is Remaining Length, while
`mqtt.length` includes the fixed header. `mqtt.msg_length` counts only
application bytes in a PUBLISH. `mqtt.number` starts at one and
`mqtt.offset` at zero per direction. Frame fields refer to the completion
packet. The JSON summary includes unfiltered publication and payload counts.

Topic names may disclose private information. `mqtt.topic` matches exact,
case-sensitive bytes and is exported only when explicitly selected for
escaped TSV. For SUBSCRIBE and UNSUBSCRIBE it refers to the first filter
literally. Use `mqtt.item_count` to detect longer lists. QoS and return
code fields likewise describe the first list entry. Credentials, client
IDs and application bytes are excluded. Client ID lengths are available.

The [streaming profile](../../analysis/streams/README.md#streaming-mqtt-311)
requires ordered data after a SYN and a supported client CONNECT before
broker data. Inspect the JSON summary for `unsupported`, `unpaired`,
`gap`, `partial` and `limit`. Resource limits return exit 4. For a single
conversation with out-of-order segments, see the following mode.

## MQTT 3.1.1

```sh
build/inspect/inspect tests/differential/mqtt.pcap --follow 1 --mqtt
```

The sample contains a subscriber publishing to its own filter through
Mosquitto. Select `jq 'select(.kind=="mqtt" and .type==3)'` for the
six copies of three publications. Use the direction, message ID and
control type together. IDs can overlap across directions.

Each MQTT row gives numeric metadata, TCP stream offsets and the packet
holding the first and last byte. The header counts the fixed byte and
Remaining Length encoding. Payload counts all remaining bytes. PUBLISH
has a separate message range. Name ranges describe client IDs, topics
or the first filter. List summaries show the first code or requested
QoS and entry count. No names, credentials or message contents are
printed. Raw stream export exposes sensitive bytes.

Use the client SYN as FIRST. A supported CONNECT is required before
observing the broker direction. This mode checks framing and sender
roles, without asserting session success or delivery guarantees.
The usual 4096 bytes and 32 units per direction apply. Check each
application_end for missing, invalid, disputed or unsupported data.

For a closed connection with full transport coverage, use the
[complete MQTT profile](../../analysis/streams/README.md#complete-mqtt-311-records).

```sh
build/inspect/inspect tests/differential/mqtt.pcap --follow 1 --full --mqtt
```

The same numeric control fields and packet origins are available for
up to 1 MiB per sender. Only a valid initial MQTT 3.1.1 CONNECT enables
broker dissection. A 5.0 CONNECT leaves the server bytes unpaired.

## Query WebSocket frames across conversations

```sh
build/inspect/inspect tests/differential/closed-ws.pcap --decode websocket 80 --where 'websocket.message.opcode=1 && websocket.mask=true'
build/inspect/inspect tests/differential/closed-ws.pcap --decode websocket 80 --tsv tcp.stream,websocket.opcode,websocket.payload_length,websocket.request_in,websocket.response_in
```

Choose a plaintext HTTP/1.1 server port. This mode requires ordered TCP
from a SYN, an observed WebSocket Upgrade request and its matching 101
response. It recognizes opening headers without verifying the accept
digest. Selected extensions, including compression, prevent handoff to
the frame parser. No decryption or standalone frame guessing is attempted.
The example's opening messages complete in packets 5 and 6. A masked
text frame finishes in packet 7. Packet 8 contains a pong and another text
frame. Each frame gets its own row.

The raw opcode is zero for continuation frames. For data frames,
`websocket.message.opcode` gives the initial text or binary opcode.
`websocket.message.offset` counts preceding data bytes in this message.
`websocket.message.length` is present on the final data frame. Controls
have no message fields. Header and payload together comprise
`websocket.length`. The sender-relative `websocket.offset` includes
preceding HTTP bytes. Frame numbers start at one per sender.

The summary counts recognized upgrades, frames, completed data messages,
control frames and data payload bytes before filtering. Check for partial
frames and fragments, malformed data, gaps, handoffs to unsupported
protocols and resource limits. Output excludes payloads and mask keys.
See the [streaming profile](../../analysis/streams/README.md#streaming-websocket-frames).

## Complete HTTP and WebSocket streams

```sh
build/inspect/inspect tools/inspect/fixtures/objects.pcap --follow 1 --full --http
build/inspect/inspect tests/differential/closed-ws.pcap --follow 1 --full --http
```

The [HTTP cursor](../../analysis/streams/README.md#complete-http-and-websocket-exchanges)
emits one request and its interim and final replies before the next
request. The first example includes an 8198-byte chunked response
starting in packet 10 and ending in packet 11. The second recognizes
a WebSocket upgrade, then reports one masked frame from A and two
frames from B. It checks framing without exposing the payloads. Use
`--objects` for the separate HTTP response object catalog.

## Complete DNS streams

```sh
build/inspect/inspect tests/differential/tcp-dns.pcap --follow 1 --full --dns
```

For the same strictly validated transport profile as the TLS and HTTP/2
mode below, this emits one `tcp_dns` row per [framed DNS message](../../analysis/streams/README.md#long-dns-transactions)
in prefix availability order. Each sender then gets an `application_end`
summary. The example pairs responses with queries 2 and 1, in that order.
Queries and replies can span packets or share one packet. The numeric
question type and class are included without printing question names.

## Longer TLS and HTTP/2 streams

```sh
build/inspect/inspect tools/inspect/fixtures/hello.pcap --follow 1 --full --tls
build/inspect/inspect tools/inspect/fixtures/http2.pcap --follow 1 --full --http2
```

Use `--full` for a capture with both SYNs, both FINs and complete
undisputed coverage after any repairs. The inspector validates both
directions before printing application rows. A reset, missing boundary,
gap or conflict returns 9 with no application rows. Resource refusal
returns 4. Each direction retains up to 1 MiB of TCP payload and up to
4096 segments that added bytes. Identical retransmissions need no
additional source slots. For partial or conflicting traffic, omit
`--full` to see the ordinary bounded follow evidence.

The [record cursor](../../analysis/streams/README.md#complete-direction-record-cursor)
emits application rows and an `application_end` summary for A, then B.
These rows omit conversation and TCP span lists. `start_packet` and
`end_packet` identify the first observed sources of the first and last
byte. Reordering can reverse these packet numbers. The boundary is
`fin`. Check each summary's `status` and consumed length independently.
Transport completeness does not imply application validity. A parser
stop leaves earlier complete rows visible. The limit is 65,536 units
per direction. The inspector emits no raw payload or header strings.

## QUIC long headers

Use the [passive decoder](../../analysis/quic/) to find coalesced
handshakes. The following query selects a v2 Handshake anywhere in the
datagram. The second version field gives the frame offset immediately
after the second packet's first byte.

```sh
build/inspect/inspect tests/differential/quic.pcap --tsv 'quic.version[1]@offset,quic.length,quic.packet_length,frame.status' --where 'quic.long.packet_type_v2=3'
```

The output retains the long-header evidence when a trailing short header
prevents further decoding. This mode has no connection keys or plaintext.

## Capture metadata

```sh
build/inspect/inspect tests/differential/metadata.pcapng --metadata
build/inspect/inspect tests/differential/metadata.pcapng --metadata |
  jq 'select(.kind=="interface_statistics") | [.section,.interface,.received,.interface_dropped,.os_dropped]'
```

This independent JSON Lines view accepts no packet filter. Classic captures
yield one `pcap` row. PCAPNG emits section and interface rows even without
packets. Join on **section and interface**. Use `resolution` and signed
`offset_seconds` from that interface for all timestamp ticks. Values that
can span 64 bits in the option payload are decimal strings. A missing key
means the writer supplied no value.

- `interface_statistics` gives sample ticks, optional interval bounds,
  received, accepted, delivered and dropped packet counts. Preserve each
  observation separately.
- `packet_metadata` contains optional flags, packet ID, queue and packet
  drop count. The one-based packet number follows the normal inspector.
- `annotation` records a comment, interface name or description, hardware,
  OS or writer application with block and value offsets. Multiple comments
  stay separate. UTF-8 values through 2,048 bytes appear as JSON text with
  control bytes escaped. Longer values or invalid UTF-8 use lowercase hex
  in chunks of at most 2,048 original bytes. Join by `value_offset` and
  order by byte `chunk_offset`. The total `length` counts bytes.

Comments, host metadata and packet annotations may contain sensitive or
misleading data. Treat them as untrusted. Only this opt-in view prints
annotation text. It omits name and address records, decryption secrets,
private options and unknown blocks. A malformed block stops the stream
with status 5. Prior output remains valid.
