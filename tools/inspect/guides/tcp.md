# Track conversations and follow TCP

[Inspector guide](../README.md) · [Exit codes](../README.md#exit-codes) · [Code paths](../views/README.md)

Start with the first observed packet number of a [conversation](../../../analysis/conversations/). Use [application records](applications.md) for individual protocol messages and [stream events](events.md) to query every conversation on a port. Run commands from the Network root.

- [Conversations and TCP evidence](#conversations-and-tcp-evidence)
- [Export a conversation report as protobuf](protobuf.md)
- [Initial round-trip time](#initial-round-trip-time)
- [TCP segments across conversations](#tcp-segments-across-conversations)
- [Time a zero receive window](#time-a-zero-receive-window)
- [Payload coverage](#payload-coverage)
- [Timestamps and selective ACKs](#timestamps-and-selective-acks)
- [Inspect keepalives](#inspect-keepalives)
- [TCP sequence and ACK analysis](#tcp-sequence-and-ack-analysis)
- [Binary TCP export](#binary-tcp-export)
- [Large transfers](#large-transfers)
- [Application framing while following TCP](#application-framing-while-following-tcp)

## Conversations and TCP evidence

```sh
build/inspect/inspect tests/replay/dns.pcap --conversations
build/inspect/inspect tools/inspect/fixtures/export.pcap --conversations --where 'tcp.flags.syn=true && tcp.flags.ack=true'
build/inspect/inspect tools/inspect/fixtures/tcp.pcap --follow 1
build/inspect/inspect tools/inspect/fixtures/tcp.pcap --follow 1 --hex
```

`--conversations` groups observed TCP and UDP traffic across the entire capture. Each JSON row identifies one [conversation](../../../analysis/conversations/) by its first packet number. Endpoints A and B are the first sender and recipient. IP addresses use two unsigned decimal strings in network order, with IPv4 in the low word. The VLAN stack encodes tag count, outer VLAN ID and inner VLAN ID at bit offsets 24, 12 and 0. Counts per sender include retransmissions. Captured and original sizes refer to frames, payload to captured transport data. The final summary reports skipped packets and packets excluded by the conversation limit. Check these counts for incomplete coverage.

With `--conversations --where EXPR`, one matching packet selects the whole
conversation. Both directions, timing, and `first` and `last` cover every
tracked packet so you can use `first` for follow. `first_match`,
`last_match` and `matched_packets` describe the selection. The summary
counts selected conversations and matching retained packets separately
from `tracked_conversations`, skipped and limited packets. Filtering does
not increase the table budget.

Use `--capacity N` before `--where` to change the listing's limit from
4096 to any count from 1 through 1048576. For example, the following
command keeps identities for 131072 TCP or UDP conversations and lists
those with a packet from the second endpoint.

```sh
build/inspect/inspect sample.pcapng --conversations --capacity 131072 --where 'flow.reverse=true'
```

The listing allocates about 400 bytes per row on Linux x86-64. It
accepts a pipe. A denied allocation exits 4 before reading input.
An undersized table keeps earlier rows. Check `limited_packets` even
after exit 0. A filter using a flow identity also returns exit 4 when
identities were lost. The capacity applies to this listing and its own
predicate. Other views have independent budgets. See the [comparison
with TShark](../../../tests/benchmarks/capture/#high-cardinality-conversations).

The `time` object records earliest and latest ticks, their span, and
backward steps among timed packets. The clock uses capture resolution and
offset as in the packet view. It is null when the clock is absent or
inconsistent. The `tcp` object records observed opening packets, FINs and
resets. A complete, ordered and timed handshake adds `syn_ack_delay_ticks`
and `initial_rtt_ticks` measured from the SYN to the SYN-ACK and final ACK
respectively. Missing packet IDs are zero. Timing estimates are null when
[the handshake checks](../../../analysis/conversations/) fail.

`--follow FIRST` selects a TCP conversation by that first packet number, emits its conversation row and then two directional stream reports. The listing and ordinary follow read through EOF before emitting results. Follow accepts neither field projection nor a predicate. Use the same capture for both commands.

On an unchanged seekable file, follow can also select a TCP conversation
beyond the listing limit. Find a candidate packet with a field filter
such as `--tsv tcp.src_port --where 'tcp.dst_port=80'`. For `FIRST`
above 4096 the [lookup](../views/target.omg) reads the prefix through
that packet to learn its address pair, ports and capture scope. The
ordinary scan then checks this tuple from the beginning. Selecting a
retransmission or a later packet in the same conversation returns exit
8. All follow modes share this check. The extra pass uses the same
descriptor and input window. On pipes the single pass still retains
4096 conversations and returns exit 4 for an unresolved selection if
the table filled.

Each direction retains up to 4096 bytes of [TCP evidence](../../../analysis/tcp/). Check the direction’s rejection counts and boundary conflicts before interpreting its spans. Span offsets start at the direction’s sequence base. Each span names the first contributing packet, with zero for a gap, and the first conflicting packet, with zero for none. Spans split at 512 bytes or a change in provenance. Disputed and missing ranges remain explicit. The synthetic [TCP capture](../fixtures/tcp.pcap) has one missing byte, one disputed byte, a retransmission and one byte in the reverse direction.

**`--hex` exposes payload data.** Only use it on captures authorized for payload inspection. It adds lower-case hexadecimal data to observed spans and a second `alternative` string to disputed spans. Neither is present on a gap. See [expected output](../fixtures/follow.jsonl) for the synthetic example.

## Initial round-trip time

Use `--conversations --latency [--capacity N] [--where EXPR]` for one
initial RTT measurement per selected TCP connection. This is the
elapsed time from the first SYN to the ACK completing the three-way
handshake. Each observation names the final ACK packet. For time from
a request to its response, use [response latency](statistics.md#response-latency).

```sh
build/inspect/inspect tests/differential/joins.pcap --conversations --latency
build/inspect/inspect tests/differential/joins.pcap --conversations --latency --capacity 512 --where 'frame.number=4'
gzip -dc tests/differential/proxy-peer.pcap.gz > build/proxy-peer.pcap
build/inspect/inspect build/proxy-peer.pcap --conversations --latency --where 'tcp.dst_port=30660'
```

The first command measures 5 ms at packet 19 and 10 ms at packet 5.
Five other TCP connections have incomplete openings, and one starts
midstream. The second command matches only the SYN-ACK in packet 4.
That packet selects the complete connection, including the final ACK
in packet 5. The last command finds nine handshakes with a p50 of
119 µs. Later resets do not erase completed openings.

The histogram identifies the metric as `tcp.analysis.initial_rtt`.
Read its [percentile bounds](statistics.md#response-latency) in seconds.
Each selected TCP connection that lacks a measurement contributes to
`missing`. Selected UDP conversations contribute to `excluded`.
The final `tcp_handshake_summary` distinguishes the following outcomes.

| Counter | Opening evidence |
| --- | --- |
| `measured` | Matching SYN, SYN-ACK and final ACK with ordered timestamps |
| `incomplete` | End of capture before the full handshake |
| `midstream` | The first segment cannot establish a conventional opening |
| `ambiguous` | An unexpected segment, such as a repeated SYN or SYN-ACK, interrupts the opening |
| `untimed` | A complete handshake has missing, reversed or incompatible clocks |

A capacity shortfall leaves the available observations visible and
returns exit 4. Check `limited_packets` before using the distribution.

## TCP segments across conversations

Use `--tcp` to inspect ACK timing, sequence gaps and receive windows in
capture order. Use `--decode tcp PORT` to restrict analysis to either
endpoint of one port. Both accept `--tsv FIELD,...`, `--values FIELD`,
`--latency`, [`--interval SECONDS`](intervals.md#event-intervals) or
[binary capture output](captures.md#save-packets-that-complete-matching-events),
followed by optional `--flows N` and `--where EXPR`. You can pipe a
capture through `/dev/stdin`. Run `--filters` to discover fields with
`"scope":"tcp"`.

```sh
build/inspect/inspect tests/differential/joins.pcap --decode tcp 51008 --tsv tcp.stream,tcp.analysis.acks_frame,tcp.analysis.ack_rtt --where 'tcp.src_port=443 && tcp.analysis.ack_rtt>=0.003'
build/inspect/inspect tests/differential/joins.pcap --tcp --latency --where 'flow.reverse=true'
gzip -dc tests/differential/stalled.pcap.gz | build/inspect/inspect /dev/stdin --tcp --where 'tcp.analysis.behind || tcp.analysis.zero_window || tcp.analysis.window_update'
```

The first command selects packet 18 on stream 7. It acknowledges packet
17 after 3 ms. Filtering runs **after** the TCP state update, preserving
references to packets hidden by the filter. The second command measures
two ACKs from reverse senders. The last command shows an overlap at 69,
zero windows at 70 and 72, then an update at 74. The overlap makes
the RTT ambiguous, so packet 70 has no `tcp.analysis.acks_frame`.

Each `tcp_analysis` row describes the current segment. Flags such as
`tcp.analysis.window_full` appear only when observed. Test a flag by
name or use `!tcp.analysis.window_full` to select rows lacking it.
A missing flag may reflect incomplete evidence. For a trace of all
changes in one connection, use [sequence analysis](#tcp-sequence-and-ack-analysis).

| Question | Fields |
| --- | --- |
| What did this ACK cover? | `tcp.analysis.acks_frame` identifies an exact retained segment boundary. `tcp.analysis.ack_rtt` gives seconds and `tcp.analysis.ack_rtt_ticks` gives the original ticks when timing is valid. |
| Is the sender constrained? | Compare raw `tcp.window` with `tcp.window_size` and its known `tcp.window_size_scalefactor`. Look for `tcp.analysis.bytes_in_flight`, `tcp.analysis.window_full`, `tcp.analysis.zero_window`, `tcp.analysis.zero_window_probe` and `tcp.analysis.window_update`. |
| Where did ordering change? | `tcp.analysis.ahead` and `tcp.analysis.behind` give the distance in sequence positions. A segment behind the previous edge might fill a gap or repeat data. `tcp.analysis.repeated_ack` means the ACK number repeated, including on data segments. `tcp.analysis.ack_beyond` indicates an ACK past the observed edge. |
| Where did evidence run out? | `tcp.analysis.ambiguous` marks a half-space comparison. `tcp.analysis.evicted_frame` identifies a boundary lost to capacity. `tcp.analysis.discarded` counts boundaries dropped after uncertain evidence or reset. `tcp.analysis.invalid` and `tcp.analysis.after_reset` mark unusable observations. |

`--tcp --latency` measures individual segment-to-ACK times. The
[distribution](statistics.md#response-latency) counts linked ACKs with
missing or incompatible clocks as `missing`. Other segments without a
link count as `excluded`. See [initial RTT](#initial-round-trip-time)
for one sample per opening instead.

The final `tcp_analysis_summary` counts every analyzed segment before
filtering and reports `selected` separately. `pending` counts boundaries
still awaiting an ACK. TSV omits the summary. The observer retains up
to 64 boundaries per sender. A full conversation table increments
`untracked` per omitted TCP packet and returns exit 4. Preserve the exit
code when consuming a pipe.

### Size TCP analysis

Use `--flows N` for 1 to 1048576 TCP conversations across **all** ports.
The default `flow_capacity` is 4096. A port selection still needs the
earlier identities to preserve stream numbers. UDP packets take no
slots in this view.

```sh
build/inspect/inspect tests/differential/joins.pcap --tcp --latency --flows 8
build/inspect/inspect tests/differential/joins.pcap --decode tcp 51008 --values tcp.analysis.acks_frame --capacity 16 --flows 8
```

The second command keeps eight identities and space for sixteen
distinct selected values. A budget of seven flows would omit the
requested port. `--capacity` sizes the value table independently.

On Linux x86-64 TCP analysis reserves about 29 MiB by default and
7.3 GiB at the maximum. This includes 352 bytes per flow for both
coverage trackers, 128 bytes for two zero-window intervals and 32 bytes for
the two idle probe histories. Packet inspection without TCP analysis avoids these
tables. The [sequence observer](../../../analysis/tcp/#sequence-and-cumulative-ack-evidence)
groups histories by depth so connections with a few unacknowledged
segments touch fewer pages. Busy flows can use the entire reservation.
Allocation refusal returns exit 4 before the TSV heading or input scan.
See the [million-flow check](../../../tests/benchmarks/capture/#tcp-ack-evidence-at-scale)
for memory and timing results.

## Inspect keepalives

```sh
build/inspect/inspect tests/tcp_linux/idle-4.pcap --tcp --tsv tcp.analysis.keep_alive_frame,tcp.analysis.keep_alive_delay --where tcp.analysis.keep_alive_ack
build/inspect/inspect tests/tcp_linux/idle-4.pcap --follow 5 --sequence
build/inspect/inspect examples/streams/idle-6.pcap --tcp --expert --where tcp.analysis.keep_alive
```

The [Linux trial](../../../tests/tcp_linux/idle.md) shows eight probes and
eight ACKs on each link. The first command returns all eight responses
while retaining the link to each preceding probe. In the second command,
packet 14 has sequence 4294967295. The reverse ACK at 15 wraps to zero.
The measured capture delay is 16836 nanoseconds. TShark 4.4.19 misses
this wrapped case in its optional heuristic. The [differential test](../../../tests/differential/tcp-idle.mk)
compares raw sequence numbers, lengths and clocks.

The [guest trial](../../../examples/streams/#reconnect-after-a-timeout)
shows three probes and no matching reply. Linux dropped replies before
they reached the TAP. In the first trial the client ignored some replies
**after** capture. A capture alone cannot establish endpoint delivery
or timeout.

| Field under `tcp.analysis.` | Interpretation |
| --- | --- |
| `keep_alive` | Empty ACK one sequence position before the next expected byte, with both streams fully acknowledged |
| `keep_alive_ack` | Reverse empty ACK at the expected sequence with at least one outstanding candidate |
| `keep_alive_candidates` | Running count on the probes and total on a matching ACK |
| `keep_alive_frame` | Direct frame reference on a reply with exactly one candidate |
| `keep_alive_delay`, `keep_alive_delay_ticks` | Seconds and ticks between that pair on comparable capture clocks |

Use `tcp.analysis.keep_alive_ack && tcp.analysis.keep_alive_candidates>1`
to select ambiguous replies. These omit the frame and delay. They can
still match a display filter. [The observer](../../../analysis/tcp/#identify-idle-tcp-probes)
requires an observed handshake, unchanged nonzero windows and an
uninterrupted sequence history. One-byte probes, persist checks and
ordinary duplicate ACKs are outside this profile. The delay is separate
from the cumulative-ACK samples used by `--tcp --latency`.

## Time a zero receive window

Which receiver advertised a closed window for at least one second?

```sh
gzip -dc tests/differential/stalled.pcap.gz | build/inspect/inspect /dev/stdin --tcp --tsv tcp.src_port,tcp.analysis.zero_window_start,tcp.analysis.zero_window_reports,tcp.analysis.zero_window_probes,tcp.analysis.zero_window_time --where 'tcp.analysis.zero_window_time>=1'
```

Packet 74 reopens the window advertised by port 44058. The first zero
appears on packet 70. The repeat at 72 leaves the starting time intact.
The elapsed time is **1.312004 seconds**. Neither intervening pure ACK
qualifies as a one-byte probe. Use `tcp.analysis.zero_window_time_ticks`
for raw capture ticks. To include recoveries without comparable clocks,
filter on `tcp.analysis.zero_window_reopened` alone.

The [tracker](../../../analysis/tcp/#time-a-zero-receive-window) measures
the gap between observations. Packets missed at the capture point can
hide earlier changes. A long interval alone cannot establish that a
sender had data queued. In the summary, `stalls` counts all intervals,
`reopened` includes `timed_stalls`, `abandoned_stalls` counts intervals
lost to closure or uncertain evidence, and `open_stalls` counts those
still open at EOF. These totals cover all analyzed segments before
filtering.

## Payload coverage

A segment behind the previous edge can supply missing data, repeat
earlier positions, or do both. Use `--tcp` to measure captured positions
before deciding which stream to inspect in detail.

```sh
gzip -dc tests/differential/stalled.pcap.gz > build/stalled.pcap
build/inspect/inspect build/stalled.pcap --tcp --tsv tcp.analysis.new_bytes,tcp.analysis.repeated_bytes,tcp.analysis.filled_bytes --where 'tcp.analysis.repeated_bytes>0'
build/inspect/inspect build/stalled.pcap --tcp --interval 1 --where 'tcp.analysis.repeated_bytes>0 || tcp.analysis.coverage_unknown'
```

Packet 69 repeats 1,024 positions. The summary counts 160,000 new
positions across the trace. Inspect `coverage_unknown` and `coverage_limit`
before using totals. The second command counts the completing packets in
each selected [interval](intervals.md#event-intervals).

| Field | Per-sender meaning |
| --- | --- |
| `tcp.analysis.new_bytes` | Captured payload positions observed for the first time |
| `tcp.analysis.repeated_bytes` | Positions already captured, even if their bytes differ |
| `tcp.analysis.filled_bytes` | New positions inside earlier holes |
| `tcp.analysis.missing_bytes` | Unobserved positions in the declared extent after this segment |
| `tcp.analysis.coverage_unknown` | Counts unavailable because the sender history is uncertain or full |
| `tcp.analysis.coverage_limit` | More than eight disjoint spans needed |

SYN and FIN can establish boundaries. A pure ACK has no coverage counts.
An ambiguous sequence, invalid boundary or exhausted span budget withholds
all later measurements for that sender. The summary counts affected
observations, including those hidden by the filter. Other evidence
remains available. Holes can arise from a short capture or reordering.
Coverage cannot identify the cause or compare payload contents. See
[tracking assumptions](../../../analysis/tcp/#payload-sequence-coverage).

## Find repeated payload and inspect the peer ACK

```sh
awk -f tests/differential/repeats.awk tests/differential/tcp-feedback.hex >build/repeats.hex
text2pcap -q -l 101 build/repeats.hex build/repeats.pcapng
build/inspect/inspect build/repeats.pcapng --tcp --tsv tcp.analysis.fast_retransmission,tcp.analysis.spurious_retransmission,tcp.analysis.repeat_ack_frame,tcp.analysis.repeat_dup_acks,tcp.analysis.repeat_ack_delay --where tcp.analysis.retransmission
```

Packet 9 starts at the missing position after duplicate ACKs 7 and 8.
Packet 11 repeats the same four positions after ACK 10 covered them.
Packet 13 repeats six more positions. Only packet 9 qualifies as fast
and only packet 11 as spurious. Use `--where 'tcp.analysis.repeat_ack_delay<0.020'`
to filter by elapsed capture time. The `_ticks` form retains the raw count.

The retransmission flag requires an observed overlap and a complete
current payload. A gap fill alone, a control segment, a zero-window probe
or lost coverage history cannot qualify. The two more specific flags
require [additional peer evidence](../../../analysis/tcp/#classify-repeated-payload).
These are capture heuristics. Duplicate capture points, changed payload
and reordered packets can all produce misleading evidence.

With `--tcp --protobuf`, [Observation.repetition](../tcp.proto) appears
only on these flagged segments. A zero peer frame means no eligible ACK.
Check `delay.known` before using the elapsed ticks.

## Diagnose TCP conversations

Use `--tcp --expert` to keep segments with stateful findings. The
[packet diagnostics](packets.md#packet-diagnostics) view covers checksums
and other properties visible in one frame. This view follows both
directions and includes the supporting TCP fields on the same row.

```sh
gzip -dc tests/differential/stalled.pcap.gz >build/stalled.pcap
build/inspect/inspect build/stalled.pcap --tcp --expert |
    jq 'select(.kind=="tcp_expert") | [.packet, .findings[].name]'
build/inspect/inspect build/stalled.pcap --decode tcp 44058 --expert --flows 1 --where 'frame.number>=73'
```

Packet 69 repeats payload. Packet 70 reports both duplicate SACK evidence
and a zero window. Packet 72 advertises zero again. Packet 74 opens the
window after 1.312004 seconds. The second command hides the earlier
packets and keeps the link from 74 to 70. A segment can have several
findings. Each repeat contributes only its most specific diagnosis.

* **Warnings** cover repeated payload, observed sequence gaps, closed
  windows, abandoned stalls, ambiguous sequence evidence, invalid options
  and exhausted coverage or ACK history.
* **Notes** cover duplicate ACKs, duplicate SACKs, filled gaps,
  zero-window probes, reopening and idle probes or their replies.

A gap can reflect reordering or a capture omission. A warning can also
describe a limit of the analyzer. Check `untracked` and `omitted_findings`
before relying on absence. In the summary `matching` counts all segments
passing the filter, `selected` counts those with findings, and `notes`
and `warnings` count their findings. Ordinary TCP totals cover all tracked
segments. [Protobuf](protobuf.md#tcp-segments) uses the same selection.

## Timestamps and selective ACKs

Use capture time to measure intervals between frames, and sender
timestamps to inspect what an ACK echoes. Each counter belongs to one
sender. A single counter tick has no assumed duration.

```sh
gzip -dc tests/differential/stalled.pcap.gz | build/inspect/inspect /dev/stdin --tcp --tsv tcp.stream,tcp.time_relative,tcp.time_delta,tcp.options.sack.dsack_le,tcp.options.sack.dsack_re --where tcp.options.sack.dsack
build/inspect/inspect tests/differential/joins.pcap --tcp --tsv tcp.time_relative,tcp.time_delta --where 'tcp.time_delta>=0.003'
```

The first command selects packet 70. Its first SACK block repeats
sequence positions 1327185752 through 1327186775. The right edge is
exclusive. The corresponding payload occurs in both packets 68 and
69. The packet does not receive an ACK RTT because of that overlap.

| Evidence | Interpretation |
| --- | --- |
| `tcp.time_relative`, `tcp.time_delta` | Exact seconds since the first packet and since the previous packet of this stream in either direction. Missing on absent, incompatible or backward clocks. For counts at a single resolution, use `tcp.time_relative_ticks` or `tcp.time_delta_ticks`. |
| `tcp.options.timestamp`, `tcp.options.timestamp_echo` | Sender TSval and echoed TSecr from the wire. |
| `tcp.analysis.timestamp_delta` | Serial step from the previous timestamp by this sender, including wrap. A backward or half-space step sets `tcp.analysis.timestamp_reversed` or `tcp.analysis.timestamp_ambiguous` instead. |
| `tcp.analysis.timestamp_echo_candidate` | The latest opposite-direction frame if its TSval matches TSecr. A repeated TSval sets `tcp.analysis.timestamp_echo_repeated` and suppresses the candidate. This test keeps only adjacent observations and cannot prove the origin of the echo. |
| `tcp.options.sack.count`, `tcp.analysis.sack_gap` | Count of valid SACK blocks and distance from the cumulative ACK to the nearest block above it. Missing gap when no such block exists. |
| `tcp.analysis.sack_bytes` | Distinct sequence positions reported above the cumulative ACK in this segment. A D-SACK below the ACK contributes zero. A block contained in another counts once. |
| `tcp.options.sack.dsack` | The first block ends at or below the cumulative ACK, or lies within the second block above the ACK. `tcp.options.sack.dsack_le` and `tcp.options.sack.dsack_re` expose its raw edges. |
| `tcp.analysis.duplicate_ack` | Repeated ACK on a segment without data, SYN, FIN or RST. Requires an unchanged sequence, unchanged nonzero window and observed peer data beyond the ACK. `tcp.analysis.duplicate_ack_frame` identifies the original ACK. `tcp.analysis.duplicate_ack_num` counts repeats from one. |
| `tcp.analysis.options_invalid` | Malformed options or ambiguous timestamp or SACK evidence. Raw fields can still help investigate the segment. |

These are passive observations. D-SACK can reflect reordering,
duplication on the path or a retransmission. Duplicate ACKs alone
cannot establish loss or the sender's congestion state. The
[fixture comparison](../../../tests/differential/#tcp-clocks-and-selective-acks)
covers both forms of D-SACK and timestamp counter wrap.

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
[sequence analysis](../../../analysis/tcp/) for exact rules.

### Receive windows and bytes in flight

The original `window` is the raw 16-bit field. `effective_window`
reports the number of bytes this sender advertises to its peer.
`window_factor` is the multiplier applied to that field, including 1
for unscaled windows after negotiation. SYN windows are always literal.
Midstream traffic can have a known raw window and an unknown effective
size. `bytes_in_flight` measures outstanding payload in the opposite
sense, from this sender toward the peer. Null denotes missing evidence.

Try the [stalled receiver](../../../tests/differential/README.md#tcp-receive-windows).

```sh
gzip -dc tests/differential/stalled.pcap.gz >build/stalled.pcap
build/inspect/inspect build/stalled.pcap --follow 1 --sequence |
  jq 'select(.zero_window or .window_update) | [.packet, .from, .effective_window]'
```

Packets 70 and 72 advertise zero. Packet 74 reopens the window.
`window_full` marks data ending at the peer's advertised right edge.
`zero_window_probe` marks a one-byte attempt at the next acknowledged
sequence in a closed window. These are capture observations, insufficient
to establish the cause of a stall. See [limits](../../../analysis/tcp/#receive-windows).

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

The [complete observer](../../../analysis/tcp/#complete-directional-export)
retains at most 1 MiB of directional payload plus a 128 KiB presence map.
Larger sequences return exit 4.
This mode inspects the same recognized TCP segments as ordinary follow.
It does not combine IP fragment reassembly, checksum enforcement or peer
acknowledgements. Any evidence lost before the transport header was
recognized is outside its observations.

## Large transfers

Use `--large` with a **seekable capture that stays unchanged** until
the command exits. Each direction retains the [binary export](#binary-tcp-export)
checks and writes captured payload to standard output.

```sh
build/inspect/inspect tools/inspect/fixtures/export.pcap --follow 1 --large --raw-a >build/large-sent.bin
build/inspect/inspect tools/inspect/fixtures/export.pcap --follow 1 --large --raw-b >build/large-received.bin
```

For filters and event columns on one large flow, see [replay a complete flow](events.md#replay-a-complete-flow).

The [index](../views/large/sources.omg) stores file locations for up to
1,048,576 segments with captured payload in the requested direction.
Every repeat uses a slot. The sequence span must fit within 2,147,483,647
payload bytes from the SYN, including across sequence wrap. Exceeding
either bound returns exit 4. Use ordinary binary export on pipes.

The reader looks up the requested packet and scans through EOF. It then
orders payload ranges and reads every overlap back from the input for
comparison. A disagreement anywhere fails before export. After validation,
the reader revisits the original bytes in TCP order using a 64 KiB buffer.
The command holds a single input descriptor and creates no payload files.
The range array reserves 32 MiB on the Linux x86-64 build. Changes to
the file during these reads can invalidate the result. A late read or
write error can leave partial output.

### Export beyond one TCP sequence cycle

Use `--acked-a` or `--acked-b` for an unchanged, seekable capture with
**both directions**. These modes write the selected sender's payload
bytes, including across multiple wraps of the TCP sequence number.

```sh
gzip -dc tests/differential/stalled.pcap.gz >build/stalled.pcap
build/inspect/inspect build/stalled.pcap --follow 1 --large --acked-a >build/request.bin
```

This Linux trace yields 160,000 bytes. A duplicate 1,024-byte block
is checked against the earlier bytes and emitted once. A and B follow
capture order. Dropping the first SYN can change which peer is A.

The observer uses the latest advancing peer ACK to locate each segment
within one maximum scaled receive window (1,073,725,440 bytes) either
side of that boundary. It needs the selected SYN, FIN, all payload bytes
and the ACK of the FIN. It rejects ACKs past observed data, ranges
outside the window, late conflicting bytes and resets with status 9.
The 1,048,576 range limit still applies. Use `--raw-a` or `--raw-b`
for a shorter transfer without peer evidence.

[The comparison](../../../tests/benchmarks/capture/#follow-an-acknowledged-transfer)
crosses 4 GiB. This assumes one connection whose observations remain
within the stated window. A capture missing an entire cycle or containing
stale packets from another cycle at identical raw positions can be
indistinguishable. An observed ACK cannot authenticate data or prove
application delivery.

## Application framing while following TCP

```sh
build/inspect/inspect tools/inspect/fixtures/application.pcap --follow 1 --http
build/inspect/inspect tools/inspect/fixtures/application.pcap --follow 9 --tls
```

Each command emits the ordinary TCP conversation and span rows followed
by [application observations](../../../analysis/streams/) for A and then B.
These modes and `--hex` are mutually exclusive. No raw header values,
URLs, TLS payloads or WebSocket payloads are exported.

`--http` assumes A is the HTTP/1.1 client. It pairs complete requests and
responses and reports recognized WebSocket frames after a candidate 101
upgrade. This does not verify the handshake. `--tls` reports complete
outer records and first-hello metadata. Neither mode guesses protocol or stream alignment
based on a port or content search.

The [synthetic capture](../fixtures/application.pcap) has a split GET at packets 4
and 5, a 101 response, a masked WebSocket text frame and two server
frames. Its second conversation contains three TLS-shaped outer records
with synthetic contents. Every application row references its directional
stream `offset` and `length`. The packets containing the first and last
byte are `start_packet` and `end_packet`. Use the preceding TCP spans for
all intermediate contributions. A final `application_end` per direction
reports usable prefix and consumed lengths, transport boundary and parser
status. Always inspect these rows for gaps and rejected inputs.
