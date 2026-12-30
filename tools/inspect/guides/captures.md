# Read and compare capture files

[Inspector guide](../README.md) · [Exit codes](../README.md#exit-codes) · [Code paths](../views/README.md)

Use [input.omg](../input.omg) to trace file offsets and read decisions. Check capture annotations separately from packet evidence. A failed binary export can leave partial output. Run commands from the Network root.

- [Streaming larger captures](#streaming-larger-captures)
- [Capture metadata](#capture-metadata)
- [Comparing two captures](#comparing-two-captures)
- [Compare across missing packets](#compare-across-missing-packets)
- [Keep fixed headers](#keep-fixed-headers)
- [Filtered capture output](#filtered-capture-output)
- [Save packets that complete matching events](#save-packets-that-complete-matching-events)
- [Save whole flows matching an event](#save-whole-flows-matching-an-event)
- [Save direct TCP references](#save-direct-tcp-references)
- [Save a DNS exchange](dns.md)
- [Save an HTTP exchange](#save-an-http-exchange)
- [Save an HTTP/2 exchange](#save-an-http2-exchange)
- [Save an MQTT exchange](#save-an-mqtt-exchange)
- [Inspector stack checks](#inspector-stack-checks)

## Streaming larger captures

The inspector reads sequentially and retains a 1 MiB window. Each classic packet including its 16-byte header or each complete PCAPNG block must fit. Header, payload and block trailer splits across reads are handled by retaining an incomplete suffix. Previously emitted records are discarded. Positions, packet numbering, predicates, section boundaries and interface clocks survive refills. The packet dissector has a separate 262,144-byte frame budget and can report `limit`.

On Linux, `inspect /dev/stdin` can consume a finite, authorized offline capture from a pipe for single-pass commands. [Whole flows](#save-whole-flows-matching-an-event), [TCP links](#save-direct-tcp-references), [DNS exchanges](dns.md), [HTTP exchanges](#save-an-http-exchange) and [MQTT exchanges](#save-an-mqtt-exchange) require a seekable file. The input must reach EOF for successful completion. The [streaming benchmark](../../../tests/benchmarks/capture/) exercises inputs beyond the 32-bit offset range without storing them on disk.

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

## Stored address names

Use `--names` on authorized PCAPNG files to see stored aliases in file
order. This reads only Name Resolution Blocks. It never performs DNS
lookups. Each JSON row identifies its section, absolute block offset
(as a decimal string), address and name offsets within the block, address
bytes in network order as hex, and one name. Repeated or conflicting
bindings stay separate. No records means no output, including on PCAP.
A name is unverified text supplied by the file.

```sh
make -f tests/differential/Makefile names
file=build/differential/names/named
build/inspect/inspect "$file" --names
build/inspect/inspect "$file" --capture-names --where 'udp.src_port=53' >build/replies.pcapng
```

**The packet filter does not filter name tables.** Even with zero
matching packets, `--capture-names` copies every supported name table
in every section. Prefer [ordinary capture output](#filtered-capture-output)
when those names should stay private. Both modes omit secrets and stale
interface statistics. `--names` rejects packet filters.

Both name modes validate a whole block before output. An invalid or
unsupported name table returns 5. A [resource limit](../../../analysis/capture/pcapng/#stored-address-names)
returns 4. Earlier blocks may already have reached stdout.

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
- The [tree comparison](../../../analysis/packet/README.md#comparing-trees)
  matches repeated fields within the same protocol occurrence. Each detail
  includes `before` and `after`, with null for missing evidence. Layer IDs
  are one-based and field indices are zero-based as in `--tree`. Field
  values are decimal strings. Unparsed bytes can change without producing
  a field row. No raw bytes are exported.

Both paths use independent 1 MiB read windows, with one packet available
from each at a time. No seek or full-file buffer is needed. Supply only
the second path after `--compare`. To compare selected traffic, prepare
aligned inputs with `--capture` first.

## Compare across missing packets

Use `--compare OTHER --align` when packets disappear from either trace.
For example, remove four packets while converting the container.

```sh
editcap -F pcapng tests/differential/joins.pcap build/subset.pcapng 1 4 5 15
build/inspect/inspect tests/differential/joins.pcap --compare build/subset.pcapng --align
```

Positional comparison reports 15 changes. With alignment, all 15
surviving packets match and the four missing packets have a null
`after`. Each `packet_difference` gives the one-based `before_packet`
and/or `after_packet` in its own file. Use `packet` to group an edit
with its layer and field rows. This number counts aligned positions,
including unchanged pairs. The summary conserves each input count.
Add `same + changed` to `removed` for the original file and to
`added` for the second.

Equal packets pair immediately. On a mismatch the inspector looks for
the first exact pair of a [longest common subsequence](../../../analysis/packet/alignment.omg)
in two windows of up to 32 packets and 1 MiB each. Each side may be
a pipe. Comparison uses link type, original length and all captured
bytes. Ties favor the fewest skipped packets, then the earlier original.
Before the common pair, it pairs changes in order and counts excess
packets as additions or removals. When no common packet is visible it
compares the current pair by position and tries again at the next pair.

Check `byte_limited` for searches shortened by a full read window.
`unanchored` counts searches with no match before one or both windows
filled. A zero count cannot prove correspondence. For example, losing
the first of several identical repeats may look like losing the last.
A reorder can appear as removal and reinsertion. Clocks, address
translation and different snapshot lengths are outside the matching
rule. Use [the benchmark](../../../tests/benchmarks/capture/README.md#aligned-comparison)
to check behavior near a refill or beyond 4 GiB.

### Compare packet clocks

Use `--align --clocks` to measure the observed time difference on each
pair of identical packets. This example shifts the timestamps and
removes four packets in the second trace.

```sh
editcap -t 2.300001 -F pcapng tests/differential/joins.pcap build/later.pcapng 1 4 5 15
build/inspect/inspect tests/differential/joins.pcap --compare build/later.pcapng --align --clocks
```

The first `clock_pair` links packet 2 in the first file to packet 1 in
the second. Subtract `before_time` from `after_time` to obtain
`delta_seconds`, here `"2.300001000"`. All three are exact decimal
strings in seconds. Times include the signed interface offset and the
full resolution of each clock. A missing timestamp gives a null time
and null difference. Zero is measured.

Use the section and interface numbers from each side when grouping
samples. The counts `earlier`, `equal`, `later` and `untimed` in the last
row sum to `same`. Changed, added and removed packets retain their
normal difference rows and contribute no clock samples. On a real
path the observed difference can include transit delay, buffering and
differences between clocks. Check for duplicate frames before drawing
conclusions about clock drift.

### Correct the second clock

If you have two independent synchronization events, append
`--calibrate LEFT1 RIGHT1 LEFT2 RIGHT2` to either clock comparison.
Each pair gives readings taken at the same instant on the two clocks.
The left clock is the reference. For the shifted example above, use

```sh
build/inspect/inspect tests/differential/joins.pcap --compare build/later.pcapng --align --clocks --calibrate 1 3.300001 4 6.300001
```

All 15 paired packets keep their observed `delta_seconds` of 2.300001000.
Each has `residual_seconds` of 0.000000000. For clocks running at
different rates, the inspector linearly maps each right timestamp between
the two right readings onto the interval between the two left readings.

- Use signed Unix seconds, optionally with a decimal fraction. All four
  anchors must fall on whole nanoseconds. Both intervals must increase
  strictly and each span can reach 18,446,744,073.709551615 seconds.
- A `mapped` row includes `corrected_after_time` in the left clock's
  units. The calculation retains the input precision and rounds once to
  the nearest nanosecond, with ties going later. `residual_seconds` is
  that timestamp minus the original left timestamp at full precision.
- A missing right reading gives `unavailable`. Outside the closed interval
  the status is `outside`. Both return null corrected values. If only the
  left reading is missing, the right clock can still be mapped but the
  residual is null.
- The comparison summary repeats the anchors. Counts under `calibrated`,
  `outside_calibration` and `unavailable` refer to the right clock.
  Earlier, equal and later counts always refer to raw measurements.

Use one clock domain per side. Separate captures with multiple independent
interface clocks before applying a single correction. Anchoring on packets
that already include propagation delay absorbs that delay into the model.
A residual is evidence relative to the chosen readings and can include
timing error, queueing or a clock discontinuity. Neither input file changes.

To write the corrected timestamps into one PCAPNG recording, pass the
same four anchors to [segments merge](../../segments/#merge-recordings-from-different-clocks).
It retains packets from both sides and requires every measured timestamp
to fall inside the calibration interval. The comparison above estimates
residuals without changing either input.

### Compare across a router

Use `--routed` when the observation points have different link headers,
IPv4 TTLs or IPv6 hop limits. It uses the [same ordered alignment](#compare-across-missing-packets)
as `--align`. Exact pairs still count as `same`. Every additional
`routed_pair` counts once in `changed` and in its `routed` subtotal.
The compact row replaces a field diff for that pair. Read `before_packet`
and `after_packet` to inspect the originals. The two header lengths locate
the first IP byte within each frame. The two hop values are the TTL or
hop limit at each observation point.

```sh
directory=tests/differential/routed
build/inspect/inspect "$directory/left.pcap" --compare "$directory/right.pcap" --routed --clocks
```

In this [private Linux router test](../../../tests/differential/routed/),
the first packet goes from 64 to 63. Its reply goes from 63 to 64 in file
order because it crossed the router in the opposite direction. With
`--clocks`, use `packet` to join each pair to its timing row. A negative
time difference can reflect traffic direction. Neither time ordering nor
the hop count identifies the path by itself.

The [matcher](../../../analysis/packet/routed.omg) requires complete,
unfragmented, equal-length IP datagrams. It compares every IP byte except
the TTL and validated IPv4 header checksum, or the IPv6 hop limit. It
accepts changes to the link envelope, including VLAN tags and padding to
the Ethernet minimum. IPv4 header checksums must verify on both sides.
Zero hop counts, IPv6 fragment headers and pending routing headers do
not qualify. Truncation, NAT, payload changes, transport checksum offload
and packet coalescing can prevent matches. Exact byte matches keep the
ordinary rules, including for truncated records.

Use scoped inputs. This mode ignores interface and VLAN isolation when
linking candidates. Repeated datagrams can be indistinguishable. It does
not establish a unique forwarding event or a measured one-way delay.

## Keep fixed headers

Use `--capture-headers` to inspect traffic patterns without retaining
application bytes or free-form capture annotations.

```sh
build/inspect/inspect tests/replay/dns.pcap --capture-headers --where dns.answer.ttl >build/dns-headers.pcap
tshark -n -r build/dns-headers.pcap -T fields -e frame.len -e frame.cap_len -e udp.srcport
```

The predicate runs on the original packet. The selected reply retains
42 bytes of the original 88. Its ports and timestamps survive. The DNS
name, TTL and address record disappear. Use a separate output path and
check the exit status. To reduce a selected exchange, pipe the output
of an exchange export through `inspect /dev/stdin --capture-headers` and
check both exit codes.

**Identifying information remains.** Addresses, ports, sequence numbers,
checksums, clock values and lengths can reveal private information.
Arbitrary data can also be placed in header fields. Review the result
before sharing it. This is unsuitable for anonymous release.

The [prefix rule](../../../analysis/packet/headers.omg) retains complete
fixed link and IP headers, then at most 20 bytes of TCP or eight bytes
of UDP. It stops before TCP or IPv4 options, IPv6 extensions, fragment
data and other IP payloads. An unsupported link or incomplete link
header yields zero captured bytes. A shortened packet keeps its original
length and checksum fields. Expect truncated dissections.

The [writer](../views/capture/headers.omg) rebuilds the original container
format. It keeps sections, interfaces and clock settings. It discards
annotations, packet options, statistics, stored names, secrets and unknown
blocks, and writes zero padding. PCAPNG Simple Packet Blocks have no
timestamp or independent captured length. Selecting one fails with exit
5. Previously emitted bytes may already have reached stdout.

## Mask addresses

Use `--capture-masked` to compare flows without retaining the original
IP address fields. The predicate sees the original traffic. For example,
this keeps the five IPv6 packets in a mixed DNS and TCP trace.

```sh
build/inspect/inspect tests/differential/joins.pcap --capture-masked --where ipv6 >build/ipv6.pcap &&
  tshark -n -r build/ipv6.pcap -T fields -e ipv6.src -e ipv6.dst -e tcp.srcport -e udp.srcport
```

Within one invocation, each selected IP endpoint receives an alias
in first-seen order, source before destination. The same input address
gets the same alias across both directions, all interfaces and sections.
IPv4 uses the benchmarking range 198.18.0.0/15 and IPv6 the documentation
prefix 2001:db8::/32. A collision with the address being replaced selects
a different subnet. These are synthetic values. One alias could equal a
different real address in the input. Separate exports use separate maps.

The output follows [the fixed header rule](#keep-fixed-headers) with
additional changes.

- Packets without a complete fixed IP header retain zero packet bytes.
- Ethernet source and destination, VLAN control fields and Linux cooked
  header fields other than the protocol are zeroed.
- IPv4 IDs and IPv6 flow labels are cleared. IPv4 checksums are recomputed
  on complete 20-byte headers and cleared for omitted options. TCP and
  UDP checksums are zero because the payload is gone. Expect truncated
  or invalid dissections. Do not replay the result onto a network.
- The [address table](../../../analysis/packet/mask.omg) holds 65,535 distinct IP
  addresses across both families. Exhaustion or 64 unsuccessful probes
  stops output with exit 4. Check the exit status before using a file.
  A prior prefix can already have been written.

**Review before sharing.** Timing, lengths, IP flags, traffic class, hop
limits, ports, TCP sequence numbers and flags survive. Equality patterns
can identify endpoints and arbitrary header bits can carry private data.
The mapping is deterministic and provides no anonymity guarantee.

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
stale interface statistics. See [packet subsets](../../../analysis/capture/pcapng/#packet-subsets)
for option handling. Retained comments, interface details, unknown
options, padding and packet data can still contain sensitive information.

The predicate is optional. Without a predicate all packets are kept.
A zero-match result still contains the capture header and interface
descriptions. Packet numbers and byte offsets change with the output
layout. Readers using libpcap may require a single link type and snapshot
length across PCAPNG interfaces. Use TShark or inspect for mixed-link
captures.

The independent [section selection fixture](../fixtures/section-selection.pcapng)
combines a big-endian Simple Packet and a little-endian Enhanced Packet,
declared section lengths, binary resolution, a negative seconds offset,
a packet comment, no-copy options and a synthetic secrets block. Filtering
for `frame.contains=450000` produces this [expected subset](../fixtures/section-subset.pcapng).

## Save packets that complete matching events

Use `--capture` after `--tcp` or `--decode NAME PORT` to write a binary
subset based on TCP state or application fields. Run the same selection
first with JSON output to check decoder limits and original packet
numbers. The binary mode emits no summary.

```sh
build/inspect/inspect tests/differential/tcp-dns.pcap --decode dns 53 --where 'dns.id=45057'
build/inspect/inspect tests/differential/tcp-dns.pcap --decode dns 53 --capture --where 'dns.id=45057' >build/exchange.pcap
tcpdump -nn -tt -r build/exchange.pcap

gzip -dc tests/differential/stalled.pcap.gz >build/stalled.pcap
build/inspect/inspect build/stalled.pcap --tcp --capture --flows 1 --where 'tcp.analysis.repeated_bytes>0' >build/repeats.pcap
```

The DNS subset contains original packets 4 and 6. Packet 4 also
completes query 45058. **A selected packet includes all captured bytes,
including other messages and unrelated data.** Omitting the predicate
keeps packets 4, 5 and 6. Two matching queries in packet 4 still produce
one copy. The TCP example keeps original packet 69, the only segment
with repeated positions.

The decoder sees earlier packets before applying the filter. Export
includes only packets that complete selected events. The writer does
not add contributing segments of a split message, earlier IP fragments,
requests for selected responses or handshake dependencies. A standalone
subset can therefore lose the context needed to decode the same event.
To retain the conversation, [save whole flows](#save-whole-flows-matching-an-event)
or use a [flow predicate](filters.md#select-packets-by-conversation)
with ordinary `--capture`.

Both modes follow the [metadata policy](#filtered-capture-output).
Specify `--capture-names` in place of `--capture` only when the output
may include **all** retained address annotations, even in sections with
no matching packet. Binary selection requires capture order. It cannot
be combined with replay, interval or tabular output.

## Save whole flows matching an event

For [QUIC](quic.md), `--capture-flows` saves every recognized packet
in the selected UDP conversation. A single tuple can carry several
attempts. Use `--capture` for only the selected datagrams.

Use `--capture-flows` to keep both directions of each TCP connection
with a matching event. Start with the same DNS ID as above. Confirm
that all nine packets survive, including the handshake and the other
query's response.

```sh
build/inspect/inspect tests/differential/tcp-dns.pcap --decode dns 53 --capture-flows --where 'dns.id=45057 && frame.number=4' >build/dns-flow.pcap
tshark -n -r build/dns-flow.pcap -T fields -e frame.number -e tcp.stream -e dns.id
build/inspect/inspect tests/differential/joins.pcap --tcp --capture-flows --flows 8 --where 'tcp.stream=7 && frame.number=18' >build/ipv6-flow.pcap
```

The IPv6 example selects the reply at packet 18 and writes original
packets 17 through 19. The selector uses the input's packet numbers,
stream IDs and conversation boundaries. It can distinguish interfaces,
VLANs, sections and observed tuple reuse. Opening the subset assigns
new packet numbers and stream IDs. A flow with several matches still
appears once, in capture order. Omitting `--where` selects every TCP flow
with at least one event for the chosen decoder.

**The output may contain unrelated private data.** Each selected flow
includes all its recognized packets, even ones which failed the filter,
including pure ACKs, retransmissions and later traffic. The usual
[metadata policy](#filtered-capture-output) applies. Name tables and
standalone secrets are dropped. A capture gap, an unrecognized IP
fragment or a truncated header can prevent identification of a packet.
This command neither reconstructs missing bytes nor follows other
connections. Inspect the ordinary event summary first to check sender
gaps or decoding failures.

Use a stable seekable file and a separate output path. Two scans use
the same open descriptor. The first records matching slots plus a
SHA-256 digest for each read. The second checks each read before parsing
and writing. The selection reserves about 4.13 MiB of virtual
memory for a bit per possible flow, 65,536 read checks and a 1 MiB
cache touched only for [filtered object export](objects.md#export-by-transfer-filter). Each read fills the remaining
space in a 1 MiB window, so the exact file limit depends on record
boundaries. The normal flow and decoder limits apply. Use
[`--flows`](events.md#inspect-services-in-busy-captures) to size the
index for application decoders, `--tcp` and
[mixed service timelines](timeline.md#save-flows-behind-matching-events).

For out-of-order TCP payloads, put [`--reorder`](reordering.md)
after `--capture-flows` and before [`--decoders`](busy.md), `--flows`
or `--where`. A missing
segment can arrive later and complete a message. The filter sees
the packet where the decoder delivers that message. Export keeps
the entire conversation in the original order.

```sh
make -f tests/differential/Makefile reordered-payload
build/inspect/inspect build/differential/reorder/dns --decode dns 53 \
  --capture-flows --reorder --flows 1 --where 'dns.id=45057 && frame.number=4' >build/dns-queued.pcap
```

Here packet 4 supplies the missing length byte for two questions
whose payload arrived in packet 3. The DNS ID matches one question,
so all nine original TCP packets survive. With `--reorder`, an unresolved
queue, a disputed retransmission or failed sequence checks in any
decoded conversation cause exit 9 before any output.

Check the process exit code before using a subset. A pipe fails with
code 3. Exhausting a flow, read-check or decoder budget on the first
scan fails with code 4 before any header is written. A changed read or
EOF during replay fails with code 18 and may leave a verified prefix.
Checks cover the bytes observed on the two scans. They do not lock the
file or detect changes made after a window was verified.

## Save every fragment in a selected flow

To preserve the original wire evidence behind [reassembled events](packets.md#decode-applications-on-fragmented-ip),
combine `--capture-flows` with `--reassemble`. This works with
`--decode`, `--timeline` and `--tcp`. **The resulting capture is sensitive.**
It includes full payloads, retransmissions, headers and unrelated messages
on the same conversation. Check the exit code before using the file.

```sh
make -f tests/differential/Makefile fragment-flows
trace=build/differential/application-fragments/mixed-6
build/inspect/inspect "$trace" --timeline web:38080,dns:53 \
  --capture-flows --reassemble --reorder \
  --where 'web.request && frame.number=8' >build/fragmented-http.pcap
```

The single matching GET selects eight TCP frames, including the earlier
fragments of both split TCP segments, the response fragments and the
opening handshake. DNS at 3 and 7 stays out. The output retains the
physical frames in input order, including any accepted duplicate IPv4
fragments. Packet and stream numbers used for selection belong to the
original capture. A reader of the subset will assign its own numbers.
Capture metadata follows the usual name-table policy.

The first scan keeps one four-byte entry per **physical fragment** to
recover its conversation once the datagram completes. It reserves 4 MiB
of virtual address space in the selection plan and touches entries as
needed. Up to 1,048,576 fragments across all sections can be retained.
Text reports do not require this history. Any rejected, expired or
unfinished datagram in the capture prevents export with exit 9, even
if a missing transport header could have belonged to another service.
Budget exhaustion gives exit 4. Both failures occur before a header
is written. Checked replay still detects changed input with exit 18.
Run `make -f tests/differential/Makefile fragment-flow-scale` to test
the exact limit and a one-fragment overflow.

## Save direct TCP references

Use `--tcp --capture-exchanges` or `--decode tcp PORT --capture-exchanges`
on an unchanged seekable input. Keep each matching segment and the
earlier frames directly named by that segment's analysis. The output
contains original packet bytes, which can include private data.

```sh
gzip -dc tests/differential/stalled.pcap.gz >build/stalled.pcap
build/inspect/inspect build/stalled.pcap --tcp --capture-exchanges --flows 1 --where tcp.analysis.zero_window_reopened >build/window-ends.pcap
build/inspect/inspect tests/differential/joins.pcap --decode tcp 51008 --capture-exchanges --where 'tcp.analysis.ack_rtt>=0.003' >build/slow-ack.pcap
```

The first command with the inspector selects the reopening at 74 and
includes the first zero window at 70. The second selects ACK 18 and its
acknowledged segment 17. All references use the original packet numbers.
Reopening the saved capture will assign new numbers.

Direct links include the exact ACK boundary, an evicted segment, a
timestamp echo candidate, the original ACK of a duplicate run, the
first zero-window report, the peer ACK for a repeat and a unique
[idle probe](tcp.md#inspect-keepalives) for a matching reply. Shared frames
are emitted once, in capture order. A match without a link contributes
only itself. The selection does not recursively follow references or
infer other supporting packets. Use [whole flows](#save-whole-flows-matching-an-event)
to replay sequence history, including intervening probes and earlier
payload overlapping a retransmission.

The sparse selection can mark 1,024 groups of 65,536 packet numbers.
Only groups containing a selected packet or direct reference count.
Exhaustion or an untracked flow returns exit 4 before writing bytes.
The usual replay checks and output error handling still apply.
[Comparisons](../../../tests/differential/tcp-links.mk) exercise both
capture formats and include refusal cases.

## Save an HTTP exchange

Use `--decode http PORT --capture-exchanges` for HTTP/1 traffic when a
persistent connection carries more than one request. This example saves
the request in packet 8 and both response segments in packets 10 and 11.

```sh
file=tools/inspect/fixtures/objects.pcap
build/inspect/inspect "$file" --decode http 38080 --capture-exchanges --where 'http.request.uri.path=/part' >build/part.pcap
tshark -n -2 -r build/part.pcap -d tcp.port==38080,http -T fields -e frame.number -e tcp.len -e http.response.code
```

A match on the request, any interim response or the final response
selects the entire pair. In the example `http.request_in=8` and
`http.chunked=true` on the final response give the same subset.
The predicate runs once per complete message. Use `||` to match
either of two messages. A conjunction must hold on one message.

The writer includes all contributing payload packets in capture order
and a FIN that ends a close-delimited reply. It skips separate SYNs,
pure ACKs and traffic after a protocol upgrade. **Packets are indivisible.**
A shared packet can expose an unrelated request, its credentials or
part of the next response. No TCP sequence numbers or checksums change.
Missing intervening traffic can prevent standalone decoding. Use
[whole flows](#save-whole-flows-matching-an-event) if you need the opening
handshake or want to run the strict capture-order decoder again.

The [same two scans and metadata rules](#save-whole-flows-matching-an-event)
apply. HTTP exchange capture uses the in-order HTTP/1 profile. Unrecognized,
incomplete or out-of-order data can prevent a message from being emitted
and matched. Check the ordinary decoder summary for gaps or truncation.
A selected request or interim response without a complete paired final
response fails with code 10 before output. Unselected incomplete requests
do not invalidate other completed exchanges. The pair index stores up to
65,536 selected exchanges over 4,096 conversations, with up to eight
pending requests per connection. It uses another 4,034,560 mapped bytes
on Linux x86-64. Exceeding the index or decoder limits returns code 4.
For larger bodies use [single-flow object export](objects.md).

## Save an HTTP/2 exchange

For a file with **both HTTP versions**, see [mixed exchange capture](web.md#save-exchanges-across-both-versions).

Use `--decode http2 PORT --capture-exchanges` on a seekable capture
of cleartext, prior-knowledge HTTP/2. Filter on a request, DATA frame,
CONTINUATION, trailer, response or RST_STREAM. This example selects the
exchange of stream 5 when its response completes. The output contains
the request HEADERS in packet 18, CONTINUATION in 20 and response in 24.

```sh
gzip -dc tests/differential/http2-timing.pcap.gz >build/timing.pcap
build/inspect/inspect build/timing.pcap --decode http2 38082 --capture-exchanges \
    --where 'http2.streamid=5 && http2.complete=true' >build/stream5.pcap
```

**Packet 24 also contains frames from stream 3.** Complete packets
can disclose unselected streams, full queries, credentials and bodies.
Only use this export on authorized data. Packet numbers change in the
subset. TCP sequence numbers, timestamps and captured bytes stay intact.

The reader records each frame's contributing packets in its TCP
direction, including split DATA and header blocks on both sides. A
reset ends the exchange. Otherwise both halves must reach END_STREAM.
Selecting a control frame such as SETTINGS or WINDOW_UPDATE alone
selects no exchange. The output may lack the preface, TCP handshake or
earlier HPACK updates, preventing standalone application decoding. Use
[whole flows](#save-whole-flows-matching-an-event) for that purpose.

The [HTTP/2 observer](events.md#follow-concurrent-http2-responses) and
[two-pass checks](#save-whole-flows-matching-an-event) apply. This view
requires complete frame history across **all** observed connections on
the service port, including unselected exchanges. A gap, invalid header
block, unsupported push, TCP reset, unfinished exchange or incomplete
frame fails with code 10 before any output. History limits return code 4.
The [packet index](../views/events/http2_capture.omg) reserves about
2.9 MiB for 4,096 connections, 16,384 exchanges and 65,536 contributing
frames. It accepts up to 64 concurrent exchanges per connection and 64
application frames completing in a single packet.

## Save an MQTT exchange

Use the [reply fields](events.md#match-mqtt-replies) to select the
PUBLISH and all related control packets from one exchange. In this
sample both publishers have packet ID 2 outstanding at once. The filter
matches the PUBCOMP in packet 25. The output contains original packets
19, 20, 23 and 25 in capture order.

```sh
build/inspect/inspect tests/differential/mqtt.pcap --decode mqtt 19883 \
    --capture-exchanges --where 'mqtt.complete=true && mqtt.time>=0.04' >build/publication.pcap
tshark -n -r build/publication.pcap -d tcp.port==19883,mqtt -T fields -e mqtt.msgtype -e mqtt.msgid
```

Use `--decode mqtt5 PORT` for MQTT 5. An opening control, intermediate
stage or terminal reply can select the entire exchange. CONNECT,
SUBSCRIBE, UNSUBSCRIBE, PINGREQ and QoS 1 PUBLISH each have one reply.
A QoS 2 exchange includes PUBLISH, PUBREC, PUBREL and PUBCOMP. A
negative MQTT 5 PUBREC ends it early. Inspect reason codes to determine
success. The broker's onward delivery uses its own connection and
identifiers.

Without a predicate this command selects all observed exchanges and
skips controls without a reply. An explicit match on QoS 0, DISCONNECT
or AUTH fails with exit 22. The same exit applies to a selected
unpaired or ambiguous control, an unresolved topic alias in a selected
exchange or a selected request without its final reply. These failures
precede the output header. A gap can prevent a control from being
decoded at all. Review the ordinary decoder summary for losses.

The predicate uses the original completing packet. The export
includes split segments and each shared payload packet once, including
any unrelated data or credentials it contains. Separate ACKs, connection
setup and earlier topic alias assignments are excluded unless selected
independently. Use [whole flows](#save-whole-flows-matching-an-event)
to keep that context or replay the strict MQTT decoder.

The same seekable input, two checked scans and capture metadata rules
apply as for whole flows. The additional index holds 131,072 ranges
across 4,096 connections, including unselected openings and intermediate
stages. It reserves about 4.6 MiB on Linux x86-64. The reply queue holds
16 outstanding or disputed keys per connection. Exceeding a budget
returns exit 4 before output.

## Inspector stack checks

The CLI allocates its 4096 timing entries only for `--conversations`
and its 32 fragment domains only for `--reassemble`. The 1 MiB input
window expires before aggregate output and HTTP object indexing.
Raw TCP extraction and HTTP objects keep separate directional scratch
buffers. On Linux, `make inspect` checks conversation listing, endpoint
summaries, raw extraction and HTTP objects with a 6144 KiB stack. Run
`make -f tests/benchmarks/capture/Makefile check` for the full-table case on
the same stack budget. The [HTTP/2 comparison](../../../tests/differential/http2-objects.mk)
checks both object listing and extraction at 5632 KiB for additional
headroom. This checks those fixtures and the tested native
build. Other targets, compiler versions or deeper callers may need more.
