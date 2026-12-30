# Select a TCP segment size from the route

The [Omega sender](throughput.omg) writes to a Linux sink over an
exclusive TAP. One setting leaves the default maximum segment size
(MSS) at 536 bytes. The other calls
[`service.enable_path_mss`](../../stack/sockets/#use-the-route-mtu-for-tcp)
before the first SYN, using the verified 1500-byte route. The two
settings share the same 4096-byte transmit ring and application code.
Timestamps take 12 bytes from the negotiated MSS on every data packet.

| Workload | IPv4 | IPv6 |
| --- | --- | --- |
| 4 KiB, default | [8 segments, 524 bytes max](mss-default-4.pcap) | [8 segments, 524 bytes max](mss-default-6.pcap) |
| 4 KiB, route MSS | [3 segments, 1448 bytes max](mss-route-4.pcap) | [3 segments, 1428 bytes max](mss-route-6.pcap) |
| 1 MiB, default | [Round 3](bulk-default-4.pcap.gz) | [Round 3](bulk-default-6.pcap.gz) |
| 1 MiB, route MSS | [Round 3](bulk-route-4.pcap.gz) | [Round 3](bulk-route-6.pcap.gz) |

The application generates a 4096-byte block with byte value
`1 + (position % 113)` at each position. Linux receives one or 256
copies, then replies `ok` and closes. The launcher compares every byte.
The sender checks negotiated MSS, timestamps, short writes, total
delivery, the two-byte reply and an orderly close with zero active
sockets. The [replay check](throughput.awk) compares the packet payload
to the pattern across segment boundaries and a sequence wrap. It
requires exactly one transmission per payload byte.

## Reproduce

Build the inspector with `make inspect`. Replay the eight saved captures
on Linux with gzip and awk from the repository root.

```sh
make -f tests/tcp_linux/throughput.mk replay
```

To record new evidence, use a regular Linux user with the [private TAP
prerequisites](timestamps.md#record-new-evidence). Use TShark, dumpcap,
socat, GNU dd and cmp. Each launch takes a fresh network and PID
namespace, checks interfaces and routes, and limits capture to 32768
packets. Run one transfer or all eight settings.

```sh
make -f tests/tcp_linux/throughput.mk run PROFILE=bulk-route IP_VERSION=6
make -f tests/tcp_linux/throughput.mk compare
```

The [launcher](throughput.mk) compares every raw TCP row with TShark.
Each printed evidence directory holds the capture, station and peer
logs, process timing and exact bodies. To match the measurements below,
run `compare` once, then run each bulk setting on IPv4 and IPv6 four more
times. Alternate the settings, starting with `bulk-route` on even rounds.
A single round needs about 14 MiB of temporary storage.

## Measurements

The [24 runs](throughput.tsv) used Network
[5927018](https://github.com/CathedralOS/Network/commit/5927018bc56285e1f8914aa48827f3f6943d35a3)
with Omega `b74e435` on x86-64 Linux 6.18.64, socat 1.8.0.3 and TShark
4.4.19. The table shows medians across five 1 MiB transfers per row.
ACK time spans the first payload to the first cumulative ACK of all
bytes as observed at the TAP. CPU is the station's user plus system
time. Station wall time also includes fixed setup and teardown waits.

| Family | MSS | Data segments | Station CPU | ACK time | ACK time range |
| --- | ---: | ---: | ---: | ---: | ---: |
| IPv4 | 536 | 2012 | 22 ms | 128.443 ms | 54.111–449.119 ms |
| IPv4 | 1460 | 753 | 14 ms | 75.639 ms | 31.448–269.256 ms |
| IPv6 | 536 | 2009 | 27 ms | 90.587 ms | 80.173–207.897 ms |
| IPv6 | 1440 | 744 | 12 ms | 56.251 ms | 20.657–79.106 ms |

The larger MSS reduced packet counts and median station CPU on this
fixture. Shared host scheduling affected elapsed time substantially.
For example, in round 3 over IPv4 the default completed in 135.824 ms
and the larger MSS took 221.693 ms. No speed guarantee follows from
these timings. Short writes, congestion credit and ACK timing can all
produce segments below the cap.

In round 3 over IPv6 Linux repeated a bare FIN in frames 1469–1470
before the station acknowledged it. An initial checker rejected the
second FIN. Replay now counts a repeated bare FIN separately and
requires matching sequence and ACK values before local close. The
same checker and TShark comparison then passed on all 24 captures.
A preliminary 4 KiB run ended capture before the closing exchange
had flushed. The launcher now leaves 550 ms for capture drain.

## What happens if the path shrinks

The [socket tests](../../stack/sockets/tests.omg) supply independently
checksummed ICMPv4 Fragmentation Needed and ICMPv6 Packet Too Big
frames quoting port 8192 to 49000, sequence 778 and IP length 1500.
They verify the quoted transmission, reject wrong scope or link
identity, reduce the IP limit to 1280 and resegment outstanding data.
A replacement route can lower the effective cap further. Larger
replacement routes leave the cap unchanged on the same connection.
The live Linux benchmark keeps the route fixed. To see Linux generate
the ICMP responses on a smaller forwarding hop, run the separate
[PMTU test](pmtu.md).
