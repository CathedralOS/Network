# Streaming inspection benchmark

Run from the Network root on Linux x86-64 with Omega, GNU Make, Bash and GNU coreutils.

```sh
make -f tests/benchmarks/capture/Makefile check large
```

The **check** target generates two local files over 2 MiB, verifies a final matching frame in each format and confirms that a truncated last block returns status 5. The **large** target pipes over 4 GiB per format directly from the synthetic generator to the inspector. No multi-gigabyte file is created. Both producer and consumer exit codes are checked.

The time printed by Bash measures each complete pipeline including generation, pipe I/O, filtering, dissection and JSON export. This is a throughput test of scanning over large records with one matching field. It does not estimate the cost of full protocol decoding or printing every packet. For a rough GiB/s measurement divide four by elapsed seconds for each pipeline.

## Aligned comparison

```sh
make -f tests/benchmarks/capture/Makefile programs compare-aligned
```

[The benchmark](alignment.mk) first distinguishes an extra 65,520-byte
frame from a run of repeats. It checks the byte limit and a 31-packet
deletion near the end of 40,965 TCP records. The final test pipes two
classic PCAP files independently. Each has a common 4 GiB prefix and
a marker packet. Only the first includes the DNS question before the
common reply. It must report 65,538 equal pairs and the single removal
at offset 4,294,967,366.

Two Linux x86-64 runs with GNU time measured 25.91 and 8.74 seconds
elapsed under different concurrent loads. Both measured 2,700 KiB
peak resident memory for the timed command. Both generators
ran separately. This input exercises long exact runs and one loss.
Repeated mismatches require more work. For small, independently checked
cases run `make -f tests/differential/Makefile alignment` with TShark
and editcap.

## TCP sequence rollover

```sh
make -f tests/benchmarks/capture/Makefile rollover
```

Use GNU time, jq and TShark. [The generator](rollover.omg) starts
one 32 KiB block before sequence zero, sends 131,074 data blocks and
interleaves cumulative ACKs. Three deliberate repeats follow ACKs.
There are 4,295,032,832 new bytes and 98,304 repeated positions.
Each reader gets a fresh, deterministic pipe. Keep about 35 MiB free
for TSV output. CI runs `rollover-small` after building the inspector.

[Check](rollover.awk) every raw sequence, acknowledgment and ACK frame
reference against TShark and require valid TCP and IP checksums. Check
the exact [diagnostic rows](rollover.jq) against the generated trace.
Across 262,154 packets per format, every sequence number, ACK and frame
reference matched. Network identified repeats at 6, 262151 and 262154.
TShark 4.4.19 identified only 262154. On both earlier frames, the
immediately preceding ACK had raw value zero and acknowledged the
original block. Report either omission and fail on other differences.
A repeated position alone cannot determine what happened at the sender.

One run on shared Linux x86-64 with a 4 MiB inspector stack gave

| Input | Reader | User CPU s | System CPU s | Peak RSS KiB |
| --- | --- | ---: | ---: | ---: |
| PCAP | Network TCP diagnostics | 3.31 | 2.02 | 2432 |
| PCAP | Network TSV | 3.48 | 3.48 | 2432 |
| PCAP | TShark fields | 6.62 | 2.61 | 280816 |
| PCAPNG | Network TCP diagnostics | 3.50 | 1.24 | 2432 |
| PCAPNG | Network TSV | 3.61 | 1.52 | 2432 |
| PCAPNG | TShark fields | 7.48 | 3.19 | 281148 |

These are reader process costs. Pipe waits and producer contention
affect elapsed time. TShark also checks both checksums and exposes
two extra columns. TCP desegmentation is disabled for this comparison.
These results cover one long connection with a short ACK history.

## Follow an acknowledged transfer

```sh
make -f tests/benchmarks/capture/Makefile acked
make -f tests/benchmarks/capture/Makefile acked-peer
```

The first command needs about 4.1 GiB free under `TMPDIR`. It compares
both exported directions with expected bytes for PCAP and PCAPNG,
one capture at a time. A marker at offset 4,295,000,064 distinguishes
the last block from the first cycle. The second command pipes the same
PCAP to TShark, then validates each block of the hex dump. It needs
several GiB of RAM and sets a 7.5 GiB virtual address limit. CI uses
short transfers plus [refusal cases](acked.mk) and the existing
[Linux stalled receiver](../../differential/tcp-coverage.mk).

On a shared Linux x86-64 worker, both exports of 4,295,032,832 bytes
passed with 6,020 KiB peak reader RSS. PCAP used 3.22 s user and 1.93 s
system CPU. PCAPNG used 3.34 s and 2.59 s. TShark 4.4.19 followed
131,074 blocks and the one-byte reply at 4,493,352 KiB peak RSS, 13.86 s
user and 13.68 s system CPU. The inspector revisits a seekable file
and writes binary output for one direction per pass. TShark reads a
pipe once and renders both directions as text. The reader metrics
exclude the generator, temporary file storage and output comparison.

## Stream field cost

Use GNU time and jq. A prior inspector with the byte-sized event
registry is optional. Set `BASELINE=path/to/inspect` to interleave its
runs and verify that every original `--filters` row still appears in
the same order.

```sh
make -f tests/benchmarks/capture/Makefile programs
make -f tests/benchmarks/capture/event-fields.mk
```

[The workload](event-fields.mk) checks 30 split records among 1,024
records and verifies one against its exact start and completion packets.
It then scans 130,816 records from a temporary capture of about 128 MiB
under a 4 MiB stack limit. The mixed scan compares the extended wire
length with the original payload length for each record. Each timed
scan writes to `/dev/null`. Generation and correctness checks run
outside the measurements.

These are medians of three runs on one shared Linux x86-64 worker.
The two builds differ by the event registry change and its five new
fields. JSON includes the two new TLS fields in the current build.
Scheduling varied widely, so use the reported user CPU and peak resident
memory for local comparisons. Override `TIME` or `RUNS` as needed.

| Scan | Byte registry CPU | Current CPU | Byte registry peak | Current peak |
| --- | ---: | ---: | ---: | ---: |
| Original TSV projection | 0.15 s | 0.15 s | 2,228 KiB | 2,308 KiB |
| JSON Lines | 0.41 s | 0.42 s | 2,228 KiB | 2,308 KiB |
| Mixed TSV projection | — | 0.16 s | — | 2,308 KiB |

## High cardinality conversations

```sh
make -f tests/benchmarks/capture/Makefile conversations
make -f tests/benchmarks/capture/Makefile million-flows
make -f tests/benchmarks/capture/Makefile endpoints
make -f tests/benchmarks/capture/Makefile million-endpoints
```

The [generator](cardinality.omg) sends nothing on the network. It writes
one raw-IP PCAP of TCP SYNs from many client tuples followed by SYN-ACKs
in reverse order. The smaller run uses 131072 tuples and the larger uses
1048576. Allow 2 GiB of free disk space and several GiB of memory for
the large reference run. Both targets require TShark, jq, GNU time and
tac. Override `TIME` and `TSHARK` to select binaries.

[Compare](conversations.mk) every stream number, reply frame number and
client port. The listing selects via `flow.reverse` and the reference
selects via the ACK flag. These predicates agree for this fixture.
Reverse the listing order to compare with reply order. Also check the
original SYN number, both direction counts, opening state, selected
packet and the absence of skipped and omitted packets. Then feed the same
file to the TSV projection through standard input. The flow filter and
columns share a single original conversation index. Reorder the columns
and compare every reply directly with the reference in capture order.

A Linux x86-64 run with Omega `b74e4359739` and TShark 4.4.19 on the
117440536-byte PCAP produced 1048576 matching triples from 2097152
packets. The inspector took 12.32 s and peaked at 412728 KiB RSS with a
4 MiB stack. TShark took 24.56 s and peaked at 2260748 KiB RSS. These
are single runs on a shared host. Times include writing conversation
JSON or three reference columns and exclude generation, normalization
and comparison. The commands perform different amounts of dissection.
This measures the stated workflow only.

A second run compared the TSV pipeline using `--flows 1048576` against
the same TShark selection. All 1048576 rows matched in order. The
projection took 6.57 s and peaked at 412840 KiB, including reading
the PCAP on standard input and writing TSV. TShark read the file by
path in 18.43 s at 2260876 KiB. The listing took 9.82 s at 412968 KiB
in this run. The data and the 4 MiB inspector stack limit were unchanged.

The endpoint targets aggregate 8192 or 1048576 conversations across
one server and many client addresses and ports. Compare each address,
port and both sent and received packet and wire byte totals with TShark
`-q -z endpoints,tcp`. The larger fixture has 1048577 rows. Normalization
sorts the tables to remove output order differences. TShark reads a
file and the inspector reads the same bytes on standard input.

On the large fixture all 1048577 rows matched with TShark 4.4.19.
The inspector wrote JSON Lines in 11.12 s at 755504 KiB peak RSS.
TShark wrote the endpoint table in 19.32 s at 2485624 KiB. These
are individual Linux x86-64 runs with Omega b74e4359 and a 4 MiB
inspector stack. Neither time includes fixture generation, sorting
or comparison. The packet decoding and output formats differ.

The small pressure checks cap virtual memory at 6200 and 8100 KiB.
The first limit previously allowed the conversation index to fit but
prevented the stack from growing for the input window. Both runs now
return 4 before any row. A separate successful 8192-conversation run
under strace paired each of the three mappings with a release.

The ordinary `check` target exercises an 8192-conversation input, a
one-row shortfall, invalid capacity and denied allocation. The
`--conversations --latency` check selects the same 8192 connections
using only reverse-direction packets. Each incomplete opening must
appear once in the missing count with a 3072 KiB stack. The
`flow-options` checks also cover retained stream IDs, histogram counts,
subset bytes, endpoint filters and negated predicates. It requires
no large reference file.

## Application selection at scale

```sh
make -f tests/benchmarks/capture/Makefile application-flows million-application-flows
```

The [recipe](tcp-analysis.mk) generates TCP openings followed by replies
in reverse order. For each group of 8,192 flows one connection uses port
57343. That port is an explicit timeline selector. There are no application
bytes. The test checks every selected packet and TCP rank against TShark.
The inspector reads a pipe with a 4 MiB stack and reserves application
slots only for the matched flows.

| Conversations | Matched controls | Inspector seconds | Peak KiB | TShark seconds | Peak KiB |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 131,072 | 32 | 3.10 | 53,916 | 7.80 | 418,428 |
| 1,048,576 | 256 | 13.86 | 413,212 | 54.86 | 2,253,404 |

GNU time measured one run on a shared Linux x86-64 builder under load.
Use the recipe on your own hardware to estimate costs. The largest
generated PCAP takes about 112 MiB. The two commands use different
dissectors and emit different fields beyond the compared identifiers.

## TCP ACK evidence at scale

```sh
make -f tests/benchmarks/capture/Makefile tcp-flows
make -f tests/benchmarks/capture/Makefile million-tcp-flows
```

The [TCP comparison](tcp-analysis.mk) reuses the same SYN and SYN-ACK
workload. Select only segments with an exact ACK link and compare all
four columns in capture order. They are packet number, stream, original
SYN number and `tcp.analysis.ack_rtt` in decimal seconds. Both tools
read a file and write TSV. The check removes the inspector heading.

On a shared Linux x86-64 host, the 1048576 selected rows agreed across
2097152 input segments. One run with the Omega binary whose SHA-256
starts with `e01c3b0f432382` took 14.65 s and peaked at 787348 KiB RSS.
TShark 4.4.19 took 28.71 s and peaked at 2261460 KiB. Times include
capture reading and TSV output. They exclude generation and comparison.
The 3072 KiB inspector stack limit applies only to the inspector.

This workload keeps one ACK boundary per sender. At 131072 flows
grouping boundaries [by queue depth](../../../analysis/tcp/#many-independent-connections)
reduced measured peak RSS from 859028 KiB to 100116 KiB. Reserving
the maximum history and flow table took about 6.6 GiB of address
space in that run. After adding timestamps and SACK history, the
reservation rose to about 6.7 GiB. Tracking [captured payload positions](../../../analysis/tcp/#payload-sequence-coverage)
adds 352 bytes per flow for both senders. Two [receive window intervals](../../../analysis/tcp/#time-a-zero-receive-window)
add 128 bytes per flow. At 1048576 flows the three
current mappings total about 7.2 GiB, including the flow index.
Deep queues can touch all of it.

The ordinary `check` includes `tcp-flow-options`. It exercises 8192 flows,
an empty file with a PCAP header, an unmatched port, counts around the
64-flow batch boundary, independent value and flow limits, and denied
history and index allocations. The last two cases must return 4 without
a header or data.

## Large TCP export

Run `make -f tests/benchmarks/capture/Makefile long-stream` with TShark,
Perl and GNU time. Allow about 260 MiB of working space. The target
writes a synthetic capture and [inspector](../../../tools/inspect/guides/tcp.md#large-transfers)
output. It decodes TShark's `-z follow,tcp,raw,0` hexadecimal rows and
compares all 133,955,584 bytes. The timings include dissection and output.
TShark writes hex to a pipe, and the inspector writes binary to a file.
The final column gives peak resident memory in KiB.

The shorter `check` uses 33 TCP payloads delivered in reverse sequence
order, crossing both 1 MiB and sequence wrap. It checks every byte under
a 3,072 KiB stack limit. Repeating the final segment with matching data
must preserve the export. Changing one repeated byte or dropping the
low-address segment must return exit 9 and no output.

The `stream-capacity` target repeats the same five bytes in 1,048,576
segments. The index must accept exactly that many payload ranges, validate
every duplicate and return five bytes. Adding a single repeat after the
FINs must return exit 4 without output. One local run reached 34,200 KiB
peak RSS in 5.14 seconds at the limit.

## Large HTTP export

Run `make -f tests/benchmarks/capture/Makefile long-sse` with jq, Perl
and TShark. The 8,388,640-byte EventSource response wraps the TCP
sequence. Each data packet starts in the middle of a record. One
ID-only record supplies an ID and retry hint to all 32,768 events.
The check compares TShark's exported HTTP body to independently
generated bytes, then checks each `sse.data` cell against the matching
line of that HTTP body. It checks every event's packet number, consumed
offset, type, ID, length and retry hint in both capture-wide and
single-flow modes with a 6,144 KiB stack. A final partial record
must appear only in the discarded tail count.

The last event selects packet 515 in completion mode and the original
file byte for byte with `--capture-flows`. In a separate replay the
test reads only the header from a pipe, changes the last byte in a
private copy of the input and then drains the pipe. This puts the
change after the first scan and before the final read. Expect status
18 and a proper prefix of the original capture, byte for byte.

Run `make -f tests/benchmarks/capture/Makefile long-http` with jq,
TShark and editcap. The [generator](http.omg) emits two GETs and two
responses on a single connection. Compare the capture-wide HTTP events
with TShark, the mixed transfer sizes and timings with the known packet
boundaries, and the exchange capture with all TCP payload carriers.
A second fixture checks that
a matched interim reply selects the whole first pair, and that the second
pair includes the server FIN needed to delimit the body. Both requests
share a packet.

In the larger exchange the first response carries a
2,097,152-byte body with Content-Length. The second contains a chunk
of that size, five more bytes and a terminating chunk. The TCP sequence
wraps in the first response.

The check compares [large HTTP export](../../../tools/inspect/guides/objects.md#large-http-transfers)
and [transfer-filtered export](../../../tools/inspect/guides/objects.md#export-by-transfer-filter)
against TShark's `--export-objects http` byte for byte in both PCAP
and PCAPNG inputs with a 3,072 KiB inspector stack. A paused pipe
test changes a late byte in a private copy during transfer-filtered
output. The process must return 18 and the prefix already written
must match the unchanged payload byte for byte. Removing a packet
from the second body or corrupting its last CRLF must prevent even the
first object from being emitted.

The same target compares request methods, completion packets, stream
rank, status codes, paired request packets and Content-Length against
TShark for [large HTTP event replay](../../../tools/inspect/guides/events.md#http11-replay).
The `H` fixture puts a HEAD and a PUT request in one packet. Its 103
and 200 replies refer to HEAD. The 201 for PUT ends at the server FIN.
Five message rows should count as three distinct completion packets.

## Large event queries

Run `make -f tests/benchmarks/capture/Makefile replay` with GNU time,
TShark and awk. The 128 MiB capture contains 130,816 TLS records on
one TCP conversation. Both readers filter for stream 0 and return
packet number, stream rank and record length. The comparison expands
TShark's comma-separated lengths and removes the inspector's heading.
All 130,816 rows matched across three local Linux x86-64 runs.

| Reader | Wall seconds, median (range) | Peak resident KiB, median |
| --- | --- | --- |
| Inspect large replay | 1.06 (0.57–1.24) | 4,396 |
| TShark 4.4.19 | 0.73 (0.51–1.09) | 166,032 |

The shared host ran other builds concurrently. Times include file reads
and output, excluding fixture generation and normalization. Inspect
validates both TCP directions before decoding, writes a row per record
and reserves 128 MiB of virtual address space for its two indexes.
TShark uses its normal dissectors and writes a row per matching packet.
These figures describe one workload with large TCP segments. More
segments at the same file size will touch more index pages.

The `records` target also moves a copy of a data segment ahead of a
preceding one, checks the original packet IDs after reconstruction, and
then corrupts the copy. The conflict must block even the TSV header.
It exercises `flow.first` after unrelated flows fill the ranking table.

## Field value capacity

Run `make -f tests/benchmarks/capture/Makefile capacity` with jq and awk.
This checks 4,097 distinct TCP source ports, a deliberately smaller
4,096-entry budget, and a stream of 1,048,576 distinct packet numbers.
The last pipeline checks encounter order and the final loss counters
under a 6144 KiB stack limit. It feeds the capture from a pipe and
checks the output as it arrives.

Each input contains 32 or 65,536 records of 65,536 bytes followed by an Ethernet frame with experimental EtherType 0x88b5. The generator intentionally chooses large records with unsupported payloads. The inspector should export exactly the last packet for each input, which tests the absolute packet number and offset independently of the rolling window. In PCAP the final frame begins after the 24-byte header, prior records and a 16-byte record header. In PCAPNG the file prefix is 72 bytes and the Enhanced Packet Block header is 28 bytes. Both timings and the second format's signed offset survive the scan.

See [small.jsonl](small.jsonl) and [large.jsonl](large.jsonl) for the expected output.

## Independent reader comparison

With GNU time and Wireshark 4.4.19 on Linux, run
`make -f tests/benchmarks/capture/Makefile compare`. Each reader consumes a
separate pipe with the same generated records. TShark runs with name
resolution off, displays only the selected EtherType and projects
frame number, timestamp and EtherType. The check fails if either reader
loses the final record or reports an unexpected timestamp. Inspect also
checks absolute offset and capture metadata against the JSON fixture.

GNU time reports elapsed, user and system seconds and maximum resident
set size in KiB for each reader, including startup and pipe stalls.
Producer memory and CPU are excluded. The raw results are in
`build/{inspect,tshark}-{P,N}.time`. The first comparison ran on a
shared Linux x86-64 worker with other builds in progress.

| Container | Reader | Wall s | User s | System s | Peak KiB |
| --- | --- | ---: | ---: | ---: | ---: |
| PCAP | inspect | 4.64 | 0.04 | 0.67 | 2440 |
| PCAP | tshark | 3.06 | 0.50 | 0.35 | 152284 |
| PCAPNG | inspect | 2.78 | 0.03 | 0.57 | 2440 |
| PCAPNG | tshark | 7.34 | 0.62 | 1.19 | 152148 |

These single runs check bounded ingestion with one matched frame.
The output formats, built-in dissectors and startup costs differ.
Wall times on shared infrastructure varied even between the two formats.
Use repeated runs on an idle machine for performance comparisons.

The **check** target also streams a SYN followed by 32 synthetic TCP
segments in decreasing sequence order through `--follow 1 --raw-a`.
Each segment contains 32 KiB of one repeated byte. The sequence wraps
through zero and FIN arrives before the gaps close. An independent
comparison checks every byte of the resulting 1 MiB export. A second
case exceeds the limit by one segment and requires status 4 with empty
standard output.

The `f` generator covers the conversation limit with 4097 distinct
synthetic TCP opening tuples and 4096 reverse-order closures on the same
sender. The check expects one excluded tuple, complete directional
accounting for the shared service endpoint and successful follow of
conversation 4096. Following conversation 4097 succeeds on a seekable
file. The same selection on a pipe returns exit 4 with no data. Packet
4098 continues an existing conversation, so selecting it on disk must
return exit 8. A larger prefix places the [export fixture](../../../tools/inspect/fixtures/export.pcap)
at packet 24574 past the first window. Both raw directions must match
the originals and diagnostics must retain the shifted packet numbers.

The same test projects flow and stream numbers without a flow filter.
The late packet of a tracked conversation retains its original identity.
Packet 4097 has no available slot. The TSV output omits it and the
process returns 4, with packets 4096 and 4098 still assigned stream 4095.

The same multi-window fixtures pass through `--capture` unchanged, then
through a filtered binary pipe to a second inspector. The filtered pipe
must contain exactly the final sentinel in each format.

## Filtering a million small packets

Run `make -f tests/benchmarks/capture/Makefile mixed` with GNU time, awk,
mergecap and TShark. The target needs about 250 MiB free. It appends
the [nghttp2 exchange](../../../tools/inspect/fixtures/http2.pcap) and
[synthetic Ethernet cases](../../../tests/differential/) in file order.
Repeating those 31 frames 32,768 times produces 1,015,808 records
in a 112,689,176-byte file. Each reader selects TCP destination 38082
or a DNS ID and writes packet number, TCP source port and UDP destination
port as TSV. Compare all 327,680 rows including empty cells on each run.
Input generation and output comparison are outside the timed commands.

The same TCP sequence numbers, addresses and clocks recur thousands
of times. This exercises field projection and output, not independent
conversations. Default TShark exceeded the 240-second timeout on this
artificial replay in a shared build environment. Use `-M 31744` to reset
TShark session state every 1024 complete repetitions. That resets packet
numbers as well. Every first packet is selected, so restore the absolute
number at each restart before comparing. Inspect runs a single pass with
no resets. Output normalization removes its header.

Linux x86-64, Omega f0013bcf, Wireshark 4.4.19 and Network 5decc26 with
this target, repeated on the same shared worker. The commands alternate
inspect then TShark. Times include startup, file I/O and TSV output.
No warmup or cache eviction. RSS is GNU time's peak in KiB.

| Run | Reader | Wall s | User s | System s | Peak KiB |
| --- | --- | ---: | ---: | ---: | ---: |
| 1 | inspect | 2.62 | 1.56 | 0.12 | 3764 |
| 1 | tshark | 28.74 | 15.75 | 0.39 | 235448 |
| 2 | inspect | 2.97 | 1.82 | 0.20 | 3764 |
| 2 | tshark | 25.79 | 14.41 | 0.26 | 236264 |
| 3 | inspect | 3.17 | 1.58 | 0.15 | 3764 |
| 3 | tshark | 40.11 | 14.72 | 0.47 | 236376 |

TShark runs a much larger dissector set and tracks connection state.
These results apply to this specific stateless query and synthetic load.

## Checksum findings across a million packets

Run `make -f tests/benchmarks/capture/Makefile expert` on the same mixed
input. Verify IPv4, TCP, UDP and ICMP checksums and select packets with a
mismatch. TShark uses its expert and checksum fields. The inspector
projects `expert.checksum`. The test restores the file-wide frame number
after each 31,744-packet TShark session reset, then compares packet number
and mismatch count for every selected row.

On one Linux x86-64 run with Omega b74e4359 and TShark 4.4.19 the outputs
matched on **98,304 packets with 131,072 mismatches** out of 1,015,808
packets. GNU time measured each process through its own TSV output.
Normalization, comparison and capture generation are outside the timing.

| Reader | Elapsed seconds | User seconds | System seconds | Peak RSS KiB |
| --- | ---: | ---: | ---: | ---: |
| inspect | 2.39 | 2.24 | 0.13 | 2,072 |
| tshark | 14.71 | 13.77 | 0.20 | 235,816 |

The reader outputs differ in width. TShark emits four separate checksum
status fields and performs additional dissection. This synthetic input
reuses tuples. The measurement does not establish general throughput,
coverage or severity parity.

## Rotating and joining 128 files

Run `make -f tests/benchmarks/capture/Makefile series` on Linux x86-64 with GNU
time, jq and mergecap. Allow about 400 MiB free. This uses the mixed PCAP
above, rotates every 7936 packets and checks the simultaneous stream against
the original. It replays all 128 files three times using each tool. Every
output must be byte-identical to the original. A final replay through inspect
must produce exactly the same 327,680 selected rows as single-file input.

One shared-worker run with Wireshark 4.4.19, unsorted file order and no
cache control yielded these values. The split step took 1.55 seconds and
1024 KiB peak RSS, including concurrent delivery to a byte comparison. The
table times file reconstruction alone. Input creation, comparison and final
inspection are outside the timed commands.

| Run | Tool | Wall s | User s | System s | Peak KiB |
| --- | --- | ---: | ---: | ---: | ---: |
| 1 | segments join | 1.64 | 0.03 | 0.54 | 1024 |
| 1 | mergecap -a | 0.75 | 0.16 | 0.15 | 226368 |
| 2 | segments join | 0.10 | 0.01 | 0.06 | 1024 |
| 2 | mergecap -a | 0.56 | 0.20 | 0.19 | 226352 |
| 3 | segments join | 0.61 | 0.02 | 0.24 | 1024 |
| 3 | mergecap -a | 0.77 | 0.16 | 0.18 | 226204 |

These timings vary widely. [segments join](../../../tools/segments/) handles
only classic PCAP inputs with identical global headers and reads one file
at a time. Mergecap supports additional formats and merge policies.

## Timestamp-ordered mixed merge

Run `make -f tests/benchmarks/capture/Makefile ordered` with GNU time, mergecap,
TShark and jq. Allow about 100 MiB free. The four inputs include classic
PCAP in both byte orders, opposite-endian PCAPNG sections and nine output
interfaces. The target repeats one packet 32,768 times in each of the
three [clock recordings](../../../tools/segments/fixtures/). These packets
all represent 1.000123 seconds. The remaining 14 packets include times
one nanosecond before and after that instant. Every source is sorted.

One run on the shared Linux x86-64 worker with Wireshark 4.4.19 produced
the following times. The processes read the same inputs and write separate
PCAPNG outputs. Timings include startup and exclude input construction
and output checks. The final output pair was compared for all 98,318
timestamps, interface IDs, captured and original lengths, encapsulations,
TShark packet hex dumps and inspect UDP port projections.

| Run | Tool | Wall s | User s | System s | Peak KiB |
| --- | --- | ---: | ---: | ---: | ---: |
| 1 | segments merge | 0.07 | 0.03 | 0.02 | 3200 |
| 1 | mergecap -I none | 0.02 | 0.02 | 0.00 | 15228 |
| 2 | segments merge | 0.08 | 0.03 | 0.03 | 3200 |
| 2 | mergecap -I none | 0.05 | 0.02 | 0.01 | 15252 |
| 3 | segments merge | 0.11 | 0.05 | 0.02 | 3200 |
| 3 | mergecap -I none | 0.04 | 0.02 | 0.01 | 15156 |

These short, tie-heavy runs show the cost of this workload only. The
[normalized merge](../../../tools/segments/) accepts at most 32 interfaces
and omits optional annotations.

## Two-input comparison

The `check` target compares the two generated files under a 4096 KiB
stack limit. The 32 differently sized frames produce changes, and the
final frame matches across formats. The `large` target uses two concurrent
classic PCAP producers with 65,537 records and over 4 GiB each, checking
that every frame matches. Both comparisons use bounded streaming windows.

A local Linux x86-64 run using two pipes, with the second exposed as a
named FIFO, took 3.66 s for the matching pair. GNU time measured 2356 KiB
peak resident memory for the inspector under timeout. This exercises the
byte equality path. A capture with many changes also pays for both packet
trees and the difference rows.

## Complete TLS record stream

```sh
make -f tests/benchmarks/capture/Makefile records
```

The `t` generator writes a synthetic, closed TCP exchange with exactly
1 MiB in one direction. Its 1024 TLS application-data envelopes each
carry 1019 opaque bytes. No handshake, keys or actual encrypted data
are involved. The 33 TCP payload segments have different alignment from
the records and the sequence wraps. A 6144 KiB stack test requires
the inspector to recover all 1024 records and attribute one split
record to packets 3 and 5. The `records` target compares every payload
length and ending packet with TShark.

## Capture-wide TLS queries

```sh
make -f tests/benchmarks/capture/Makefile records
make -f tests/benchmarks/capture/Makefile large-records
```

`records` compares 1024 record lengths and completion packets against
TShark for both full follow and streaming decode. It then pipes 130816
records through the streaming view. `large-records` generates 4303323136
TCP data bytes on one stream, checks the final event's packet, offset and
ordinal, and requires both FINs. The inspector runs with a 6144 KiB stack.
Inputs are generated offline with opaque synthetic TLS application data.
No large capture file is written.

## Merge captures while correcting an independent clock

Run `make -f tests/benchmarks/capture/Makefile merge-large` on Linux
with GNU time. Two synthetic producers stream over 4 GiB each. One
writes microsecond PCAP. The other writes big-endian PCAPNG with a
−3 second interface offset and nanosecond resolution. The
[merger](../../../tools/segments/#merge-recordings-from-different-clocks)
maps −3 and 3 measured seconds onto 0 and 6 reference seconds. A second
process reads the result as it arrives. The check compares each packet
number, input interface, corrected epoch and captured length, including
the two distinct sentinel packets after the 4 GiB boundaries.

A local Linux x86-64 run with a 6 MiB stack limit forwarded
131,074 packets and 8,590,983,264 record bytes in 20.15 seconds.
GNU time reported 3,200 KiB peak RSS for the timed merge command.
Time includes waiting on the producers and on the inspector and awk
consumer. This single run measures the full streaming pipeline with
large records, including backpressure. It excludes compilation.
