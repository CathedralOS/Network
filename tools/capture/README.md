# Opt-in loopback capture

This standalone Linux x86-64 tool links `libpcap.so.0.8`. The
[inspector](../inspect/) has no dependency on libpcap and never opens a
network interface. The capture program writes **raw, unredacted classic
PCAP** to standard output, including application payloads. Use it only for
authorized local traffic and protect any recordings. Standard error carries
diagnostics and counters.

From the repository root with Omega and libpcap installed, run the offline
checks and inspect a synthetic stream.

```sh
make -f tools/capture/Makefile check
build/capture/capture --offline tools/capture/loopback.pcap 58322 10 2 |
  build/capture/inspect/inspect /dev/stdin
```

The explicit live form for an authorized, isolated local test is
`capture --loopback PORT PACKETS SECONDS`. It uses the process's existing
permissions. Capture denial exits with code 4. No other device name,
promiscuous mode or arbitrary filter is available. A second form,
`capture --offline FILE PORT PACKETS SECONDS`, reads a local regular capture
file via `pcap_open_offline` and uses the same filter and output loop.
The input filename cannot be `-`. Avoid blocking devices and pipes as
offline input. Use shell pipeline error checking when both exit codes
matter.

## Selection and bounds

- Require a decimal port from 1 to 65535, a matching-packet cap from 1 to
  4096 and a duration from 1 to 30 seconds. No leading zeros or signs.
- Select TCP or UDP with either port matching and **both** IP addresses in
  IPv4 127.0.0.0/8 or both IPv6 ::1. Only Ethernet link type is accepted.
  Port matching follows libpcap semantics. Noninitial fragments, extension
  headers and tagged traffic may not match. The tool does not reassemble.
- Live mode opens only Linux `lo` with promiscuous mode off, a 65535-byte
  snapshot, 10 ms buffer timeout and nonblocking reads. Install the filter
  before reading and recheck each returned record with
  `pcap_offline_filter`. Offline mode applies the latter once per record.
- The monotonic deadline covers the packet loop. Idle live reads wait 1 ms.
  File open, host calls and blocked output can extend wall time. Use an
  outer timeout to bound a stalled pipeline. The offline snapshot may not
  exceed 262144 bytes. Stop at one million examined packets or 1.1 million
  iterations even if the clock stalls.
- The provider passes each libpcap-owned header/data pair back to
  `pcap_dump` before the next read. Packet pointers never escape into the
  pure library. Output is flushed after each matching packet.

At the end of an opened dump, stderr reports examined and written packet
counts, deadline expiry, and libpcap receive, kernel drop and interface drop
counters. Live counters have platform-specific semantics. Unavailable
statistics are null, including all three drop/receive counters for offline
input. A failure can leave a partial capture. Check the exit code.

| Exit | Meaning |
| --- | --- |
| 0 | EOF, packet cap or deadline |
| 2 | Invalid arguments |
| 3 | Input unavailable |
| 4 | libpcap reported capture permission denied |
| 5 | Unsupported link, snapshot, activation or capture setting |
| 6 | Filter compilation or installation failed |
| 7 | Output failure |
| 8 | Packet read failure |
| 9 | Clock or work budget failure |

## Tests

`make -f tools/capture/Makefile check` runs three pure policy comparisons
on native and Psi and performs offline checks. [The seven-frame Ethernet
fixture](loopback.pcap) includes IPv4 UDP and TCP and IPv6 TCP on port
58322. A different port, one nonloopback endpoint in each family and ICMP
are excluded. The [expected PCAP](selected.pcap) contains packets 1, 3 and
7. Tests also cover count limits, a pipeline into the inspector, empty
selection, bad selectors, unsupported links, truncated input and /dev/full.

On an authorized isolated host expected to **deny** capture, the separate
`make -f tools/capture/Makefile denial` target requests a one-second,
one-packet live capture on port 58322 with output discarded. The development
environment returned permission denied with zero bytes emitted. Successful
live delivery has not been verified there. No live access is attempted by
the default check.

## Rotation and pressure

Pipe stdout through [segments](../segments/) for bounded packet and byte
rotation, concurrent inspection, then ordered multi-file replay. The
[isolated guest](../../tests/guest/) verifies this route with a loopback
TCP conversation. Use separate stderr logs and enable shell pipefail.

The final statistics include `stop` (EOF, packet limit, deadline, error
or work limit), `idle_polls`, `rejected` by the user-space filter,
`failed_packets` during output and `late_reads` returned at or beyond
the deadline before filtering. For completed reads,
`examined = written + rejected + failed_packets`. Live kernel filtering
can discard other traffic before any user-space accounting. The kernel
receive counter has platform-specific semantics. Never infer lost packets
by subtracting the written count.

`dump_ticks` and `longest_dump_ticks` measure total and maximum elapsed
monotonic ticks for dumping and flushing each packet.
`ticks_per_second` supplies the scale. `dumps_ge_10ms` counts calls
lasting at least 10 ms, including scheduling delays. These counters
indicate potential backpressure. They do not prove loss or identify a
single cause. The writer checks both flush errors and the stream's sticky
error flag. A broken pipe can terminate a process before final statistics.

The optional `make -f tools/capture/Makefile pressure` delays an offline
pipe reader for 200 ms. It assumes the Linux pipe buffers less than the
roughly 300 KiB written during the test. One local run forwarded 4096
packets unchanged, counted one slow dump, and recorded 234 ms for the
longest dump. The test requires one slow dump and a byte-exact prefix.
