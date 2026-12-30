# Track conversations and follow TCP

[Inspector guide](../README.md) · [Exit codes](../README.md#exit-codes) · [Code paths](../views/README.md)

Start with the first observed packet number of a [conversation](../../../analysis/conversations/). Use [application records](applications.md) for individual protocol messages and [stream events](events.md) to query every conversation on a port. Run commands from the Network root.

- [Conversations and TCP evidence](#conversations-and-tcp-evidence)
- [Initial round-trip time](#initial-round-trip-time)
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
