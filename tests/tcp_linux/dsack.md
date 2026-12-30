# A duplicate SACK from Omega to Linux

The [station](timestamps.omg) runs the [two-way echo](timestamps.md).
Linux writes its 1,313-byte response in one call and waits 800 ms
before closing. The private namespace accepts the first two pure
Omega ACKs to Linux port 18181 and drops the third, after capture.
This drops the acknowledgment for the final 265 bytes. The other
application still exchanges all 1,313 bytes on port 49162.

When Linux repeats the final segment, Omega sends a single ACK with
the [duplicate range](../../stack/endpoints/tcp_window/#report-duplicate-sequence-ranges)
as its first SACK block. The header now has 44 bytes, including
timestamps. The rule for 32-byte TCP headers passes this reply.
Linux must increment `TcpExt.TCPDSACKRecv` by exactly one within this
namespace. The station independently verifies a single report, exact
delivery and byte counts, both closes and no active sockets.

## Packet evidence

[Network afcabe3](https://github.com/CathedralOS/Network/commit/afcabe366c98531ad0a2c5292b422afaf791b235)
used Omega `b74e435`, Linux 6.18.64, socat 1.8.0.3 and TShark 4.4.19.
In every capture below the counter went from 0 to 1 and Linux
dropped one packet at INPUT, 52 IP bytes over IPv4 or 72 over IPv6.
Only the live test can check the local counter and the firewall.

| Capture | Echo tail | Dropped ACK | Linux repeat | Omega DSACK | Raw range, right exclusive | Repeat delay |
| --- | ---: | ---: | ---: | ---: | --- | ---: |
| [IPv4](dsack-4.pcap) | 13 | 16 | 35 | 36 | 2144537664–2144537929 | 206.439 ms |
| [IPv6](dsack-6.pcap) | 14 | 17 | 36 | 37 | 4136748299–4136748564 | 213.832 ms |
| [IPv6 before the ACK](dsack-before-6.pcap) | 14 | 18 | 15 | 19 | 160616660–160616925 | 10.519 ms |

In the last capture Linux repeated the segment **before any Omega
ACK for the response**. The subsequent firewall drop cannot explain
that repeat. The first checker rejected this order. Replay now reports
it explicitly and requires the same bytes, flags, segment boundaries,
one ordinary ACK and one subsequent DSACK covering exactly those
bytes. Two further dual-family rounds matched the first ordering.

## Reproduce

Use the [isolated Linux prerequisites](timestamps.md#record-new-evidence)
and a kernel exposing `TCPDSACKRecv` in the namespace's
`/proc/net/netstat`. Run as a regular user. The Linux peers use only the
synthetic TAP. From the repository root, run

```sh
make inspect
make -f tests/tcp_linux/timestamps.mk run PROFILE=dsack IP_VERSION=4
make -f tests/tcp_linux/timestamps.mk run PROFILE=dsack IP_VERSION=6
```

Read `linux.log`, `station.log` and `drops.log` in the printed evidence
directories. The [launcher](timestamps.mk) also compares every TCP row
with TShark. For offline inspection without the device, run

```sh
make inspect
make -f tests/tcp_linux/timestamps.mk replay
build/inspect/inspect tests/tcp_linux/dsack-before-6.pcap --tcp --tsv tcp.options.sack.dsack_le,tcp.options.sack.dsack_re --where tcp.options.sack.dsack
```
