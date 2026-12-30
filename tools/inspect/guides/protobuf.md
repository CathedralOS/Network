# Read inspector reports in another program

Choose [packets](#packet-trees) to retain every field occurrence and
[conversations](#conversations) for bidirectional totals. The two reports
use different schemas. Record the command with each file.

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
