# Rotate and replay classic PCAP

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

## Ordered replay

`segments join FILE...` reads 1 to 4096 inputs in argument order, one
descriptor at a time. Use published files for one recording session.
Pass paths shorter than 4096 bytes. The 24-byte global headers must
match byte for byte, including endianness, timestamp units, snapshot
length, link flags and reserved words. The output preserves every record
and drops duplicate global headers. There is no timestamp sorting, gap
detection, format conversion or directory polling. Use explicit file lists
for subsets. Packets are renumbered by the downstream reader in replay
order. PCAPNG inputs are outside the scope of this classic PCAP tool.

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
| 4 | Record, input count or file budget exceeded |
| 5 | Invalid or incomplete classic PCAP |
| 6 | Incompatible global header |
| 7 | Output creation, write, close or publication failed |

[main.omg](main.omg) owns arguments and process status. [stream.omg](stream.omg)
keeps the bounded read window, batches and segment lifecycle.
[linux.omg](linux.omg) owns the Linux system calls. The pure
[PCAP batch planner](../../capture/pcap/series.omg) validates record
boundaries independently of storage and timing.

Run `make -f tools/segments/Makefile check` for pure comparisons, a live
FIFO, collisions, truncation, incompatible headers and resource limits.
Run `make -f benchmarks/capture/Makefile series` to [compare file-order
replay](../../benchmarks/capture/) with mergecap on 128 segments.
