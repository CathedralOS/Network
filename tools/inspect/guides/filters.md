# Select packets and export fields

[Inspector guide](../README.md) · [Exit codes](../README.md#exit-codes) · [Code paths](../views/README.md)

[Query compilation](../../../analysis/query/) decides which rows match. [Projection](../../../analysis/query/projection.omg) decides which fields each row contains. Run commands from the Network root.

- [Packet fields and output](#packet-fields-and-output)
- [Export captured bytes](#export-captured-bytes)
- [Protocol and endpoint filters](#protocol-and-endpoint-filters)
- [Combining typed filters](#combining-typed-filters)
- [Select packets by conversation](#select-packets-by-conversation)
- [DNS question and answer filters](#dns-question-and-answer-filters)
- [Metadata and span columns](#metadata-and-span-columns)

## Packet fields and output

The syntax is `inspect FILE [FIELD,... | --tsv FIELD,...] [--where EXPR]`. Run `inspect --fields` without a capture to list one JSON object per known field, for example `{"version":1,"id":20,"name":"udp.src_port"}`. Predicates use exact case-sensitive names. An unknown predicate name is an error. A bare name tests existence. See [expression semantics](../../../analysis/query/README.md) for logical operators, numeric ranges, IP prefixes, MAC addresses, byte searches and bounded parser limits.

Packet selection precedes field projection. The query `inspect tests/replay/dns.pcap dns.answer.ttl --where udp.src_port=53` selects only packet 2, whose UDP source port is 53, and exports its DNS answer TTL of 300. Original packet numbers and byte offsets are preserved. No match yields an empty output stream with exit code zero.

Run `inspect --filters` without a capture to discover the full display
vocabulary in JSON Lines. Each row has a name, literal type, accepted
comparison operators, a `bare` flag indicating presence tests and
`tsv` indicating whether the name is usable as a column.
For [comparisons between fields](../../../analysis/query/README.md#comparing-fields),
`field_operators` lists the operators that accept another field of the same type.
An `id` appears only on projectable numeric fields. Flag and status rows
also list named symbols. For example, `tcp` has an empty operator list
and supports bare use. `tcp.port` accepts unsigned comparisons while
`tcp.src_port` also has a field ID.

[Frame predicates](../../../analysis/query/README.md#frame-metadata) also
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

Select up to 16 comma-separated names. JSON preserves every selected occurrence in wire order. `--tsv` writes a header even when nothing matches. Its first column is the packet number. Subsequent columns follow the requested order, with decimal wire values, empty cells for missing fields and comma-separated repeated values. Include [metadata and span columns](#metadata-and-span-columns) for status and provenance. [Byte searches](../../../analysis/query/README.md#byte-searches) select a frame, IP packet, transport segment, transport payload or DNS message. No matching bytes are exported.

```sh
build/inspect/inspect tests/replay/dns.pcap udp.src_port,dns.id --where 'ipv4.src=192.0.2.0/24 && frame.contains=6578616d706c65'
build/inspect/inspect tools/inspect/fixtures/objects.pcap --tsv tcp.seq --where 'tcp.payload contains "GET "'
build/inspect/inspect tests/differential/tcp-dns.pcap --decode dns 53 --tsv dns.id --where 'dns contains b0:01:81:80:00:01:00:01'
build/inspect/inspect tests/differential/mixed.pcap --tsv vlan.tci,tcp.seq --where 'ipv6.src=2001:db8::/32 && (tcp.seq || udp.src_port > 1024)'
```

Example output for the filtered synthetic query in [tests.omg](../tests.omg)

```json
{"version":1,"packet":1,"section":0,"interface":0,"link_type":1,"offset":40,"captured":59,"original":59,"time":{"ticks":"1000002","resolution":6,"offset_seconds":"0"},"status":"ok","dns_by_port":true,"fields":[{"id":30,"name":"dns.id","offset":42,"length":2,"value":"4660"}]}
```

Packet numbers begin at one in file order. Section and interface IDs begin at zero. The packet starts at the top-level file offset. Each field gives its frame-relative offset and number of bytes. For the example, the DNS transaction ID occupies file bytes 82 and 83. A derived field can point to its contributing bytes. Numeric field values and 64-bit timestamps are decimal strings to preserve precision across JSON runtimes. Time is null for untimed packets. Units and offsets follow the [record model](../../../analysis/capture/pcap/README.md).

Packet status describes the [dissector](../../../analysis/packet/inspect.omg) result. For example, `ok` permits a reported bad IPv4 checksum. `dns_by_port` records whether port-based dispatch selected DNS. Ordinary output contains no raw payload bytes or strings from the capture. Addresses and other decoded metadata can still be sensitive.

## Export captured bytes

**Use only on authorized captures.** A raw column can disclose credentials,
addresses or application content. A byte search or presence test alone
keeps the bytes out of output. To export them, name the column explicitly
in `--tsv`. Neither JSON field selection nor `--values` accepts these
columns.

```sh
build/inspect/inspect tests/replay/dns.pcap --tsv udp.dst_port,udp.payload --where 'udp.payload && udp.dst_port=53'
build/inspect/inspect tools/inspect/fixtures/objects.pcap --tsv frame.captured,tcp.payload --where 'tcp.payload contains "GET "'
build/inspect/inspect tests/differential/tcp-dns.pcap --decode dns 53 --tsv dns.response_to,tcp.payload --where dns.response_to
```

The first command selects packet 1. Its payload starts with DNS ID
`1234`. The second selects packets 4 and 8, whose payloads start with
`47455420`. The last command exports the original TCP payload for each
packet that completed a matching DNS response.

| Column | Bytes available |
| --- | --- |
| `frame.bytes` | All captured frame bytes, including link headers and padding |
| `tcp.payload` | Captured TCP data after a complete header and options |
| `udp.payload` | Captured UDP data after the eight-byte header, within the UDP length |

Cells use lowercase hexadecimal with two digits per byte. An empty cell
means there are no captured bytes in that range. A bare field in
`--where` selects a nonempty range. Use `frame.truncated` to distinguish
a shortened capture. Include `frame.length` and `frame.captured` for
original and recorded sizes.

On [stream events](events.md) the bytes come from the original completion
frame. Multiple events can share that frame. Use [TCP follow](tcp.md)
for reconstructed streams. Large cells are streamed through a bounded
buffer. Check the exit status before using output, since a failed write
can leave an incomplete row.

## Protocol and endpoint filters

```sh
build/inspect/inspect tests/differential/mixed.pcap --tsv vlan.id,vlan.priority --where 'eth && vlan && tcp.port=51201 && ipv6.addr=2001:db8::/32'
build/inspect/inspect tests/differential/ipv6-options.pcap --tree --where 'ipv6.fragment || ipv6.routing || ipv6.authentication'
```

The first command selects packet 3 with VLAN IDs 813 and 288 and
priorities 3 and 5. Tags appear outermost first. The second selects
three distinct extension headers. Layer names and either-endpoint aliases
are [display predicates](../../../analysis/query/README.md#protocol-presence-and-either-endpoint).
Use `--fields` for numeric projection names.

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
parentheses. [Typed membership](../../../analysis/query/README.md#combining-filters-and-testing-membership)
supports single values, CIDRs and inclusive ranges. A range matches one
field occurrence, including on repeated fields and endpoint aliases.

```sh
build/inspect/inspect tests/differential/mixed.pcap --tsv udp.src_port,tcp.src_port --where '(udp.port in {53,67..70} or tcp.port in {80,443,51200..51300}) and not frame.number in {1..2,10}'
build/inspect/inspect tests/differential/mixed.pcap --where 'frame.number in {1,3..8} and (ipv4.src in {192.0.2.0/24,198.51.100.0/24} or ipv6.src in {2001:db8::/32,::1})'
```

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

The [filter index](../views/selection.omg) numbers TCP and UDP independently
from zero in file order before packet selection. It uses the same
[identity rules](../../../analysis/conversations/) as unfiltered listing.
Changing the capture, for example by exporting a subset, can renumber
streams. A packet query using these keys allocates an index with space
for 4096 conversations by default. Frames outside the transport profile
lack all four keys.
The CLI rejects these keys for `--reassemble`, which emits reconstructed
datagrams without a corresponding original transport observation.

If that index fills, the inspector continues matching retained flows.
It excludes every packet of an omitted flow even for negated expressions,
reports the omission on standard error and exits 4 after writing retained
results. Treat such output, including `--capture`, as incomplete.

### Size the flow index

Use `--flows N` before `--where` when a packet filter or column needs
between 1 and 1048576 original conversations. For example, keep the
original stream numbers when exporting only reverse traffic.

```sh
build/inspect/inspect tools/inspect/fixtures/application.pcap --tsv tcp.stream,flow.first --flows 8192 --where 'flow.reverse=true'
build/inspect/inspect tools/inspect/fixtures/application.pcap --values tcp.stream --capacity 256 --flows 8192 --where 'flow.reverse=true'
```

The second command reserves space for 256 distinct selected values and
8192 original conversations. The two limits are independent. A failed
allocation returns 4 before any heading or record is written. For
`--capture` this budget applies before writing the subset. DNS transactions
and [selected endpoint counts](statistics.md#tcp-and-udp-endpoints) retain
their own budgets. For the conversation
listing use [`--conversations --capacity N`](tcp.md). [TCP analysis](tcp.md#size-tcp-analysis)
also accepts `--flows` to size its TCP identity and sequence history
storage together. Application decoders and single-stream replay manage
their own state.

## DNS question and answer filters

```sh
build/inspect/inspect tests/differential/dns-answers.pcap --tsv dns.answer.type,dns.answer.ttl --where 'dns.qname=example.test && dns.answer.aaaa=2001:db8::/32'
build/inspect/inspect tests/differential/dns-answers.pcap --tree --where 'dns.qname_suffix=test && dns.rcode=3'
```

The first command selects a mixed-case question and projects the CNAME,
A and AAAA types and TTLs in wire order. The second selects the name-error
response. [DNS name predicates](../../../analysis/query/README.md#dns-selection)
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
[exact Unix seconds](../../../analysis/capture/pcapng/README.md#decimal-epoch-seconds)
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
chosen conversation limit and exit 4 apply to both. An untracked over-limit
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
with `--filters`. See [repeated wire fields](../../../analysis/query/README.md#repeated-wire-fields)
for missing values and type restrictions. In DNS over TCP mode, DNS
wire offsets start at the message ID and cannot be added to the
completion packet's file offset.
