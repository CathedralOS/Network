# Collect selected local traffic

This standalone Linux x86-64 tool links `libpcap.so.0.8`. The
[inspector](../inspect/) has no dependency on libpcap and never opens a
network interface. The capture program writes **raw, unredacted
PCAP or PCAPNG** to standard output, including application payloads. Use it only for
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
permissions. Capture denial exits with code 4. For a recording,
`capture --offline FILE PORT PACKETS SECONDS`, reads a local regular capture
file via `pcap_open_offline` and uses the same filter and output loop.
The input filename cannot be `-`. Avoid blocking devices and pipes as
offline input. Use shell pipeline error checking when both exit codes
matter.

## Select an interface and one endpoint

Use `capture --interface DEVICE ADDRESS PORT PACKETS SECONDS [--pcapng]`
only on an authorized link. The address is the source **or** destination
of the selected endpoint. The port must belong to that same side. For
example, selecting 192.0.2.2 port 43123 excludes a datagram **from**
port 43123 **to** 192.0.2.2 port 43124. Neither name resolution nor
caller-supplied filter expressions are supported.

[CLI parsing](main.omg) checks all limits before dispatch.
[Selection](interface.omg) uses the [numeric host parser](../../protocols/url/host.omg)
for dotted IPv4 or unbracketed IPv6. Use an existing Linux interface
of 1 to 15 ASCII letters, digits, hyphens, underscores or dots. Leading
dots or hyphens, `any` and `lo` are refused. Use `--loopback` for `lo`.
The [provider](linux.omg) checks the kernel interface index before
calling libpcap. An index only confirms existence. The caller remains responsible for authorization.

Run `make -f tools/capture/Makefile isolated-device` on Linux with user
and network namespaces, iproute2, socat, jq and TShark. The
[fixture](isolated.mk) creates both ends of a virtual cable inside a
new namespace without an external route. It sends three datagrams per
trial, including the wrong-side example, and checks each recording
independently. Namespace creation must succeed before any interface
is opened.

## Observe the same endpoint on two links

Use `capture --pair FIRST SECOND ADDRESS PORT PACKETS SECONDS --pcapng`
when authorized to record both devices. The same address and port
apply to both links. The device names and kernel indices must be
distinct. Both handles must be ready and filtered before any output.
An error on the second open releases the first handle too.

PCAPNG interface 0 corresponds to FIRST and 1 to SECOND. The
[read loop](pump.omg) polls each handle once per round and sleeps
only on an idle round. Packet and time limits apply to the whole
recording. Two observations of the same datagram count as two packets.
Order follows reads, so packet timestamps can decrease between links.
The two opens happen in sequence and clocks are not synchronized by
this tool. The [summary](counters.omg) gives one JSON line per device
with its interface ID and the shared stop reason. Compare packet rows
to `inspect FILE --metadata` to identify a link and its final counters.

## PCAPNG and loss observations

Append `--pcapng` for a single little-endian section with one or two
named Ethernet interfaces. Classic PCAP is the default for single inputs. The same fixed filter, port, deadline and packet limits apply.

```sh
build/capture/capture --offline tools/capture/loopback.pcap 58322 10 2 --pcapng >build/filtered.pcapng
build/capture/inspect/inspect build/filtered.pcapng --metadata
```

Live output records the selected interface name. Offline output uses `offline` and never
records the source path. Only selected packet bytes, original lengths,
snapshot size and libpcap microsecond timestamps carry over. This is a
fresh recording. Use the inspector's capture subset mode for preserving
the original PCAPNG interfaces and copyable options.

Successful live recordings end with an Interface Statistics Block
per device, timestamped at the observation, including idle captures. Compare
`delivered` to `written` on standard error. When available, `received`
and `os_dropped` record libpcap's receive and kernel drop counts.
These counters are platform-specific and can include both loopback
directions. Interface drops are included only for a nonzero reading
because zero can mean unsupported. There are no synthetic counters
on offline input. A failure may leave a partial stream without final
statistics. Check the exit status.

The [packet reader](pump.omg) copies the current 24-byte libpcap
header, checks lengths and time, then copies at most 256 KiB into a
private fixed buffer before advancing libpcap. The [writer](output.omg)
uses a second buffer for one complete block. Negative times, fractions
of at least a second and microsecond timestamp overflow are refused.

Run `make -f tools/capture/Makefile isolated-ng` only where creation
of a private user and network namespace is available and authorized.
The test enables just that namespace's loopback, emits synthetic UDP
and checks both busy and idle captures against TShark and the inspector.
It exits on namespace failure without opening a host capture device.

## Observe up to eight links and lift lab budgets explicitly

Use `capture --interfaces DEV1,DEV2[,...] ADDRESS PORT PACKETS SECONDS --pcapng`
to capture from 1 to 8 distinct named Linux interfaces into a single PCAPNG
section (interface IDs `0..N-1` follow the CSV order). All handles must open,
verify distinct kernel interface indices, and install filters before any bytes
are written; any partial failure releases every opened handle.

Opt-in production flags may follow any capture mode:

- `--any-link`: accept non-Ethernet link types decoded by
  `analysis/packet/link.omg` (`0` NULL/BSD loopback, `1` Ethernet, `101` Raw IP,
  `108` OpenBSD LOOP, `113` Linux SLL1, `228` Raw IPv4, `229` Raw IPv6, `276`
  Linux SLL2) and record each interface's actual `link_type` in its PCAPNG IDB.
  Default mode remains Ethernet-only (`DLT 1`), and unknown link types are
  still refused with exit code `5`.
- `--filter EXPR`: replace the default filter with a caller-supplied BPF
  expression validated by the pure, formally verified allowlist in
  [bpf_policy.omg](bpf_policy.omg) (`tcp`, `udp`, `icmp`, `icmp6`, `arp`, `ip`,
  `ip6`, `src`, `dst`, `host <IP>`, `net <CIDR>`, `port <1..65535>`, `portrange`,
  `and`, `or`, `not`, parentheses; max 191 bytes / 32 tokens). DNS hostnames,
  raw byte indexing, and arbitrary libpcap keywords are refused with exit code `2`.
- `--buffer-kib K`: configure the Linux `AF_PACKET`/TPACKET_V3 kernel ring
  buffer size (`256..65536` KiB via `pcap_set_buffer_size` before activation).
- `--budget-packets N` (`1..10000000`) and `--budget-seconds S` (`1..86400`):
  explicitly lift the default `4096`-packet / `30`-second lab caps and scale the
  bounded work-iteration ceiling accordingly.

Pipe stdout directly into `inspect /dev/stdin --stream [--where EXPR] [--flush-every N]`
(optionally through `segments split` or `segments ring`) for continuous real-time
JSONL packet, flow, heuristic classification, and diagnostic streaming with no
seekable file requirement.

## Selection and bounds

- By default, require a decimal port from 1 to 65535, a matching-packet cap from 1 to
  4096 and a duration from 1 to 30 seconds (no leading zeros or signs). Use
  `--budget-packets` and `--budget-seconds` to opt into larger explicit caps.
- Loopback and offline modes select TCP or UDP with either port matching
  and **both** IP addresses in IPv4 127.0.0.0/8 or both IPv6 ::1. Named
  devices select one endpoint instead, unless overridden by a validated `--filter`.
  Default mode requires Ethernet framing; add `--any-link` for supported
  non-Ethernet link types.
  Port matching follows libpcap semantics. Noninitial fragments, extension
  headers and tagged traffic may not match. The tool does not reassemble.
- Live mode opens each Linux interface with promiscuous mode off, a 65535-byte
  snapshot, optional `--buffer-kib` kernel ring buffer sizing, 10 ms buffer
  timeout and nonblocking reads. Install the filter before reading and recheck
  each returned record with `pcap_offline_filter`. Offline mode applies the
  latter once per record.
- The monotonic deadline covers the packet loop. Idle rounds wait 1 ms.
  File open, host calls and blocked output can extend wall time. Use an
  outer timeout to bound a stalled pipeline. The offline snapshot may not
  exceed 262144 bytes. Default mode stops at one million examined packets or
  1.1 million iterations even if the clock stalls; `--budget-packets` /
  `--budget-seconds` scale those finite ceilings proportionally.
- Classic output passes each libpcap-owned header/data pair back to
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
