# Rotate, replay and merge packet captures

`segments` is an optional Linux x86-64 tool. It uses explicit local paths,
standard input and output. It never opens a capture device. The [capture
provider](../capture/) retains its loopback-only, port, packet and time
restrictions. **Both recordings and standard output contain unredacted
payloads.** Use a private directory, authorized sources and trusted readers.
Keep the directory and its parents under your control throughout the run.

Build and try a complete synthetic workflow from the repository root.
Use Bash with pipeline failure reporting. The inspector receives complete
records as they arrive and retains its usual state across file boundaries.

```sh
set -o pipefail
make -f tools/capture/Makefile check
dir=$(mktemp -d build/run.XXXXXX)
build/capture/capture --offline tools/capture/loopback.pcap 58322 10 2 2>build/source.log |
  build/segments/segments split "$dir" 1 65575 10 2>build/split.log |
  build/capture/inspect/inspect /dev/stdin --conversations >build/live.jsonl
build/segments/segments join "$dir"/*.pcap 2>build/replay.log |
  build/capture/inspect/inspect /dev/stdin --conversations | cmp - build/live.jsonl
```

After authorization in an isolated machine the live producer can be
`capture --loopback 58322 10 2`. See the [disconnected QEMU
exercise](../../tests/guest/) for a working guest with no host interfaces.
To record without concurrent inspection, redirect split's stdout to
`/dev/null`. Use an outer timeout for pipelines with blocking peers.

## Rotation

`segments split DIR PACKETS BYTES FILES` reads classic PCAP from stdin.
Each file has its own copy of the original 24-byte global header. The
single stream on stdout has one global header and every accepted record
in original order, regardless of the number of files. A header-only input
produces a header-only stream and no files.

- Supply nonzero decimal numbers without leading zeros. Each file can hold
  up to 1,000,000 packets and 40 to 4,294,967,296 bytes including headers.
  Up to 4096 files may be published. The file budget caps disk use by
  `BYTES * FILES`. There is no wraparound, eviction or reuse of old files.
- A file closes on reaching its packet limit, having less than 16 bytes
  free, encountering the next record that would exceed its byte budget,
  or reaching EOF. A record must fit whole in a fresh file and in the
  1 MiB input window, including its 16-byte packet header.
- Start with an empty directory. The writer opens it once and creates
  `0001.part`, `0002.part` and so on with exclusive creation and mode
  0600 before umask. After successful close it uses Linux
  `renameat2(RENAME_NOREPLACE)` to publish `0001.pcap`, `0002.pcap` and
  so on. Readers can inspect any published file without waiting for EOF.
  No existing file is replaced. Atomic visibility assumes a supporting
  filesystem. There is no fsync or power-loss durability guarantee.
- Output is synchronous. A slow console, pipe or disk may stall capture.
  Check the source's timing and drop counters. A failed write, publication
  or interrupted process may leave a private `.part` file. Treat it as
  incomplete. A malformed input can still publish its complete prefix.
  If any command fails, treat the overall recording as partial.

## Rolling retention

Use `segments ring NEW_DIR PACKETS BYTES FILES` to keep the most recent
FILES segments. The limits for each file and the stdout stream are the
same as for split. The output directory **must not exist**. The writer
creates it with mode 0700 before umask. Use a trusted private parent. Do
not change names in this directory during capture. A second invocation
cannot resume or erase an existing recording.

```sh
dir=$(mktemp -d build/flight.XXXXXX)
build/segments/segments ring "$dir/last" 1 256 2 <tools/capture/selected.pcap >"$dir/all.pcap"
build/segments/segments join "$dir/last"/*.pcap >"$dir/tail.pcap"
```

The writer uses increasing 20-digit sequence numbers. After it publishes
a complete new segment, it unlinks the oldest published name outside the
retention window. The new file becomes visible before the old one expires.
There is room for one extra segment during recording, so plan for
`(FILES + 1) * BYTES` plus filesystem overhead and any old files held
open by readers. Publication or eviction failure stops the writer. The
last good data may coexist with a partial or extra file. Check exit
status and the `published`, `evicted` and `retained` counters. An interrupted
process can leave an incomplete directory without a final report.

A reader with an open descriptor may finish an evicted segment. A live
directory listing is not a snapshot. For consistent replay, use the
ordered names after the writer exits, or process its complete stdout
while recording. There is no expiry by elapsed time. The source owns
the capture deadline.

`make -f tools/segments/Makefile ring` checks a FIFO reader held across
eviction, partial input, collision refusals and 12,000 publications with
three retained files. The last three rejoin to the original fixture.

## Ordered replay

`segments join FILE...` reads 1 to 4096 inputs in argument order, one
descriptor at a time. Use published files for one recording session.
Pass paths shorter than 4096 bytes. The 24-byte global headers must
match byte for byte, including endianness, timestamp units, snapshot
length, link flags and reserved words. The output preserves every record
and drops duplicate global headers. There is no timestamp sorting, gap
detection, format conversion or directory polling. Use explicit file lists
for subsets. Packets are renumbered by the downstream reader in replay
order. Use `join` to restore one continuous classic PCAP from rotated files.

## Timestamp merge

`segments merge FILE...` merges sorted classic PCAP and PCAPNG inputs into
one little-endian PCAPNG section on stdout. For example, inspect a
microsecond recording alongside a nanosecond recording and two interfaces
using different clocks.

```sh
build/segments/segments merge tools/capture/selected.pcap \
  tools/segments/fixtures/nano.pcap tools/segments/fixtures/clocks.pcapng \
  2>build/interfaces.jsonl |
  build/capture/inspect/inspect /dev/stdin >build/merged.jsonl
```

Use local completed files. Each must have nondecreasing packet times,
including across section boundaries. The merger assumes that clocks share
an epoch after signed interface offsets. It cannot estimate skew or drift.
The [exact comparison](../../analysis/capture/pcapng/order.omg) works with decimal
and binary resolutions and keeps sub-nanosecond precision. Within an input,
packets retain their original order. On an exact cross-input tie the later
file argument wins, as in `mergecap -I none` on Wireshark 4.4.19.

Each input interface gets a distinct output ID, even across different
sections of one file or identical link types. The merger assigns IDs as
it encounters interface descriptions, reading to the first packet of each
file in argument order before emitting output. Stderr reports one JSON
mapping per emitted interface. `input` is the one-based file argument,
`section` and `interface` are zero-based in the input and `output` is
the zero-based ID in the new section. For example,

```json
{"kind":"interface","output":3,"input":3,"section":0,"interface":1}
```

The normalized capture keeps each interface's link type, snap length,
timestamp resolution and signed seconds offset, plus packet ticks, lengths
and bytes. It discards original file offsets, section metadata, optional
packet fields, interface names, comments and unrecognized blocks or options.
Keep the original captures and mapping for provenance. Classic PCAP link
flags are refused. Simple Packet Blocks lack timestamps and are refused.

[source.omg](source.omg) maintains a 96 KiB window for each of up to 32
inputs. Each whole input record or block must fit the window, including
all headers and options. [merge.omg](merge.omg) holds one packet per
input and up to 32 distinct interfaces in total. It scans only the current
heads. A late error can leave a valid prefix, including already emitted
packets when a later timestamp decreases. Always check the exit code.

## Merge recordings from different clocks

When you have two independent synchronization events, use
`segments merge --calibrate LEFT1 RIGHT1 LEFT2 RIGHT2 LEFT RIGHT`.
The first file uses the reference clock. The second uses the measured
clock. Each pair records one instant in signed Unix seconds on those
clocks. All interfaces in the second file must share that time base
after their individual signed offsets. This command takes exactly two
files. For example, create a delayed copy to verify the procedure.

```sh
editcap -F nsecpcap -t 2.300001111 tests/differential/joins.pcap build/shifted.pcap
build/segments/segments merge --calibrate 1 3.300001111 4 6.300001111 \
  tests/differential/joins.pcap build/shifted.pcap \
  >build/synchronized.pcapng 2>build/synchronized.jsonl
```

Check the exit status before opening the result. Both captures contain
19 packets. The new capture contains all 38, including duplicate bytes.
On equal output timestamps, the right input wins as in ordinary merge.
The stderr calibration row records the anchors separately from the
interface mappings. Retain the originals and that log together.

The [clock comparison](../inspect/guides/captures.md#correct-the-second-clock)
and merge share [linear interpolation](../../analysis/capture/pcapng/calibration.omg).
It checks the original input order before rounding. The left timestamps
stay unchanged. The right timestamps round once to the nearest nanosecond
with exact halves going to the later tick. No packet is extrapolated.
Use whole-nanosecond anchors with strictly increasing intervals. A
decreasing input, even by less than one output tick, stops the merge.
The entire reference interval must fit one unsigned 64-bit nanosecond
clock with a signed whole-second interface offset. Invalid arguments
fail before opening either file.

The [independent checks](calibration.mk) compare the shifted example
with mergecap, editcap and TShark. A second fixture applies a 100 ppm
correction across mixed byte orders and binary and decimal interfaces.
For negative instants inspect the actual ticks and signed offset. TShark
4.4.19 printed `-3.000000001` as the epoch for one nanosecond after
−3 seconds. Its UTC calendar view correctly gave 23:59:57.000000001 on
31 December 1969. The corresponding decimal epoch is `-2.999999999`.

## Outcomes and checks

Stderr ends with counts for completed inputs, published files, forwarded
packets and forwarded record bytes including packet headers. A failed
output batch may have partially reached a consumer. A broken pipe can
terminate the process before reporting. Check all pipeline statuses.

| Exit | Outcome |
| --- | --- |
| 0 | All inputs processed |
| 2 | Invalid arguments |
| 3 | Open, read or input close failed |
| 4 | Record, interface, input count or file budget exceeded |
| 5 | Invalid or incomplete capture |
| 6 | Incompatible global header or unsupported capture feature |
| 7 | Output creation, write, close or publication failed |
| 8 | Untimed packet in timestamp merge |
| 9 | Decreasing input times in timestamp merge |
| 10 | Measured packet outside the calibration interval |

[main.omg](main.omg) owns arguments and process status. [stream.omg](stream.omg)
keeps the bounded read window, batches and segment lifecycle.
[linux.omg](linux.omg) owns the Linux system calls. The pure
[PCAP batch planner](../../analysis/capture/pcap/series.omg) validates record
boundaries independently of storage and timing.

Run `make -f tools/segments/Makefile check` for pure comparisons, a live
FIFO, collisions, truncation, incompatible headers and resource limits.
Run `make -f tests/benchmarks/capture/Makefile series` to [compare file-order
replay](../../tests/benchmarks/capture/) with mergecap on 128 segments.
For timestamp ordering, `make -f tools/segments/Makefile compare` compares
timestamps, encapsulations, interface IDs, lengths and complete packet
bytes against mergecap and TShark. The [fixtures](fixtures/) exercise
microsecond, nanosecond and binary clocks. A larger workload runs with
`make -f tests/benchmarks/capture/Makefile ordered`.
