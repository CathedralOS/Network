# Read inspector reports in another program

Choose [packets](#packet-trees) to retain every field occurrence and
[conversations](#conversations) for bidirectional totals. Use
[diagnostics](#packet-diagnostics) for just the findings and [TCP segments](#tcp-segments)
for ACK links and receive windows. [DNS and TCP openings](#dns-and-tcp-openings)
connect replies to handshakes. Record the
command with each file so a reader can choose the corresponding schema.

## Packet diagnostics

```sh
build/inspect/inspect tests/differential/mixed.pcap --expert --protobuf \
  --where 'frame.number=13' >build/problems.pb &&
protoc -Itools/inspect --decode=cathedral.network.expert.v1.Report \
  expert.proto <build/problems.pb
```

The [diagnostic schema](../expert.proto) reuses packet record coordinates
and field evidence. Packet 13 contributes two observations. For each,
check the [code](packets.md#packet-diagnostics), severity and evidence.
If the field ID is absent, the span identifies the frame or its cut point.
Add the frame-relative offset to `record.offset` with checked arithmetic.

Read each length-delimited field 1 as one Observation. Field 2 ends the
stream with a Summary including selected and scanned packets, severity
totals and counts per code. Check the process exit, summary version 1,
`omitted` and `flow_limit`. A short capture container can leave a syntactically
valid prefix without a summary. A clean selection still receives one
summary. Writes can batch several observations or split across pipe reads.

Run `make -f tests/schema/expert.mk check` after `make inspect`. It decodes
seven inputs with protoc, checks every emitted JSON finding and count and
re-encodes byte-for-byte. For a larger test run the mixed capture benchmark
and then `make -f tests/schema/expert.mk scale`. On one Linux x86-64 run
with Omega b74e4359 the reader scanned 1,015,808 packets, selected the first
31,744 and emitted 22,528 findings in 2,006,536 bytes with 2,200 KiB peak
RSS. The measurement excludes the separate protoc decode.

## Packet trees

```sh
build/inspect/inspect tests/replay/dns.pcap --tree --protobuf \
  --where 'udp.src_port == 53' > reply.pb &&
protoc -Itools/inspect --decode=cathedral.network.packets.v1.Report \
  packets.proto < reply.pb
```

The [packet schema](../packets.proto) preserves original numbering. This
example returns one packet numbered 2. Read the record offset in the
uncompressed capture. Add a field or layer offset with checked arithmetic
to locate a span. Check both the captured length and the actual file
before reading. A computed value may have no byte span. Keep captures
and reports together under the same access controls. The report contains
addresses and numeric values even though it omits raw frames.

- `record.status` identifies a packet in the capture. `status` describes
  dissection. A short or unsupported packet can still have useful layers.
  `overflow` reports a limit on stored evidence. Inspect both values.
- A parent of zero denotes a root. Other parents are one-based positions
  in the packet's layer list. Use `first_field` and `field_count` as a
  zero-based range. Only use `declared` if `known` is true. Names come
  from the [layer](../../../analysis/packet/layers.omg) and
  [field](../../../analysis/packet/inspect.omg) catalogs. Preserve order
  and duplicates. Unknown numeric IDs can appear in future releases.
- `has_time` distinguishes a missing timestamp from tick zero.
  `resolution` uses the PCAPNG convention. A clear high bit means a
  power of ten. A set high bit means a power of two. Divide ticks by
  that power using the low seven bits as exponent and add the signed
  seconds offset. Keep 64-bit integers exact throughout.

For large captures, stream field 1 (one length-delimited Packet) until
field 2 (Summary). The writer batches complete fields into 16 KiB and
holds at most 20 layers and 64 fields per packet. A generated reader
that materializes the entire Report can exceed memory or message limits.
Require exactly one terminal summary, version 1 and exit zero. Compare
`selected` with the number of received packets and `scanned` with the
unfiltered input count. The non-OK and overflow counters cover selected
packets only. A flow limit can make selection incomplete even if a
summary arrived. Reject a missing summary or failed command, including
a prefix ending exactly at a packet boundary.

## TCP segments

```sh
gzip -dc tests/differential/stalled.pcap.gz |
  build/inspect/inspect /dev/stdin --tcp --protobuf \
    --where 'tcp.analysis.zero_window_reopened' >build/recovered.pb &&
protoc -Itools/inspect --decode=cathedral.network.tcp.v1.Report \
  tcp.proto <build/recovered.pb
```

The [TCP schema](../tcp.proto) reuses packet coordinates. Here the only
selected packet is 74, yet `stall.start_frame` is 70 and the summary
counts 169 analyzed segments. Filtering follows state updates. Each
length-delimited field 1 is one observation in capture order. Its
`stream` is zero-based. Its `first` and other frame references are
one-based, with zero for a missing link. `reverse` is relative to
the first sender in that conversation. No packet payload is exported.

Check the status and presence flags before using a numeric value.
Use `segment.delta_ticks` only with `TIME_MEASURED`, `stall.ticks`
only with `stall.timed` and feedback durations only when `known`.
All use the record clock except `timestamp_delta`, which counts TCP
timestamp units. [Window scaling and ACK evidence](tcp.md#tcp-segments-across-conversations)
can be incomplete. [Coverage](tcp.md#payload-coverage) tracks byte positions.
An optional field 10, `repetition`, identifies [repeated positions](tcp.md#find-repeated-payload-and-inspect-the-peer-ack)
and links to the latest eligible peer ACK when available. Inspect
`repetition.delay.known` before reading its ticks. Older producers omit
this field even when coverage detects overlap.

Feedback fields 12–16 describe [idle probes](tcp.md#inspect-keepalives).
Check `keep_alive` and `keep_alive_ack` before using
`keep_alive_candidates`. Only a reply with a unique candidate has a
nonzero `keep_alive_frame`. Check `keep_alive_delay.known` before using
the delay. Older producers omit all five fields.

Require a single field 2 summary with version 1, a matching `selected`
count and successful exit. For `--decode tcp PORT` the summary reports
the port. Zero selects all ports. If `--flows N` fills, check `untracked`
and expect exit 4 even if the summary is present. A truncated capture
can produce complete observations without a summary.

With `--tcp --expert --protobuf`, each emitted Observation has one or
more `findings` (field 11). Read the stable Code and Severity enums.
The summary includes `diagnostics` (field 7) even for an empty result.
Check that `notes + warnings` matches the number of findings and
`omitted` is zero. See [the filtered example](tcp.md#diagnose-tcp-conversations).

## Conversations

Generate bindings from [conversations.proto](../conversations.proto).
The inspector writes one binary `cathedral.network.v1.Report` to stdout.
The build needs no protobuf runtime. This example reads the second TCP
conversation with the reference decoder.

```sh
build/inspect/inspect tools/inspect/fixtures/application.pcap \
  --conversations --protobuf --where 'tcp.stream == 1' >build/selected.pb
protoc -Itools/inspect --decode=cathedral.network.v1.Report \
  conversations.proto <build/selected.pb
```

The report contains the conversation starting at packet 9, with all
six packets selected. The summary counts both tracked conversations.
Each direction counts observed frames and payload, including repeats.
See [conversation semantics](tcp.md#conversations-and-tcp-evidence) for
scope, addresses, VLANs and matching. The output includes addresses and
ports. Keep it with the same protections as the capture.

## Streaming and completion

1. Read a repeated length-delimited field 1 for each selected flow in
   first-observation order. Parse one Flow at a time for large reports.
   The writer buffers up to 1 KiB per encoded field and batches complete
   fields into writes of up to 16 KiB. A pipe read can split a field.
2. Read exactly one terminal Summary in field 2. Require schema version
   1 and the declared selected count. An empty result still has a summary.
   The bytes for an interrupted write may parse as a valid prefix.
   Reject missing, malformed or inconsistent summaries.
3. Check the process status. With `--capacity N` (1 to 1,048,576),
   packets from new conversations beyond the limit increment
   `listing.limited`. The tool still reports retained flows and exits 4.
   Check `listing.skipped` for packets without eligible transport evidence.
   Discard a report on any other error. A write failure can leave a prefix.

Consume the packet clock as integer ticks and its own resolution and
signed offset. Check `mixed`, `timed` and `regressions` before computing
durations. A handshake time requires a complete opening and comparable
timestamps. Endpoints A and B identify observation order. No application
role or guaranteed delivery follows from those labels.

## Verification

[Independent checks](../../../tests/schema/#conversation-reports) include
a 131,072-conversation capture with replies in reverse order. In one run,
the inspector emitted 21,937,572 bytes in 0.65 seconds with a 53,252 KiB
peak resident set. These numbers cover the inspector alone. After decoding
with protoc 3.21.12, every stream number, final frame and reply destination
port matched TShark 4.4.19. Measure again on the intended hardware.

## DNS and TCP openings

```sh
build/inspect/inspect tests/differential/joins.pcap --joins --protobuf \
  --where 'tcp.stream=7' >build/opening.pb &&
protoc -Itools/inspect --decode=cathedral.network.joins.v1.Report \
  joins.proto <build/opening.pb
```

[Report](../joins.proto) carries connections in field 1 and references
in field 2, ordered by the first TCP packet number within each list.
Here `first=17` links query 15 and reply 16 to the opening through ACK 19.
References can be absent or multiple. Check `reason` on **every** reference.
Only `LIVE` entries contribute to the candidate count. An unknown query
has no `query_packet`. An absent duration differs from zero elapsed ticks.
Use the [clock and matching rules](joins.md) when comparing observations.

Field 3 must end the report with `schema_version=1`. Treat exit 4 as
partial evidence even when decoding succeeds. Inspect `evicted_queries`,
`omitted_dns`, `omitted_references` and `untracked_packets`. A filtered
report still counts all DNS inputs in the summary. Select one format per
invocation. Use [capture export](joins.md#save-the-referenced-packets) for
the actual packets.

## Live streams and indexed sessions

```sh
cat tools/inspect/fixtures/application.pcap |
  build/inspect/inspect /dev/stdin --stream --where 'tcp.stream=1' \
    --flush-every 4 --protobuf >build/stream.pb &&
protoc -Itools/inspect --decode=cathedral.network.stream.v1.Stream \
  stream.proto <build/stream.pb

printf 'summary\npacket 1\nbytes 1 0 14\nquery udp.dst_port=53\nquit\n' |
  build/inspect/inspect tests/replay/dns.pcap --session --protobuf >build/session.pb &&
protoc -Itools/inspect --decode=cathedral.network.session.v1.Session \
  session.proto <build/session.pb
```

[Stream](../stream.proto) (`cathedral.network.stream.v1.Stream`) and
[Session](../session.proto) (`cathedral.network.session.v1.Session`) emit
each `Event` or `Response` immediately as a complete length-delimited field 1
(tag `0x0a`, varint length, payload) with zero cross-record batching so
interactive callers and live pipes decode one message as soon as it arrives
while `protoc --decode` decodes the entire stream directly. `Session` reuses
`cathedral.network.packets.v1.Packet` for `packet`, `tree` and `query` hits
and sends raw `bytes` (not hex) for `BytesSlice.data` and
`FollowResult.preview_a` / `preview_b`. Verify both schemas with
`make -f tests/schema/session-stream.mk check`.
