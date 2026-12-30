# Three idle TCP connections to Linux

The [Omega client](idle.omg) opens three TCP connections through the
[socket service](../../stack/sockets/#monitor-an-idle-tcp-peer) on a
single isolated TAP. Each owner has one socket, four bytes of queued
send credit and 14 seconds of permission. Linux runs three socat
listeners. Each can return one four-byte line and close.

The trusted provider sets a two-second idle interval and up to three
checks one second apart for this test only. A normal application
starts with keepalives disabled. The test drops ACKs **after** they
arrive on the TAP. The capture therefore shows all the peer replies,
including the ones the Omega endpoint never receives.

| Linux port | Probes | ACKs dropped | Outcome |
| --- | ---: | ---: | --- |
| 18181 | 2 | 0 | Echo `one` and newline, then close |
| 18182 | 3 | 1 | Recover after one second, echo `two` and newline, then close |
| 18183 | 3 | 3 | Time out after the final reply interval, send no application bytes |

The first two owners wait for the third timeout before writing.
Each verifies its own echoed bytes and the peer FIN before sending
its FIN. The client requires two normal closes, one failure and zero
active sockets. Timeout is local. The third Linux process is still
waiting when the lab shuts down its private namespace.

## Read the saved evidence

```sh
make inspect
make -f tests/tcp_linux/idle.mk replay
build/inspect/inspect tests/tcp_linux/idle-4.pcap --tsv frame.time_epoch,tcp.seq,tcp.ack,tcp.flags --where 'tcp.port=18183'
```

[IPv4](idle-4.pcap) and [IPv6](idle-6.pcap) were recorded with
Network 5424856 and Omega b74e435 on Linux x86-64. On port 18183
the client SYN has sequence 4,294,967,295. Its next sequence wraps
to zero. The three keepalives use the previous sequence without
payload, and Linux acknowledges zero each time. See IPv4 packet
pairs 14–15, 20–21 and 22–23, or IPv6 15–16, 21–22 and 25–26.
TShark 4.4.19 marked only the first of these pairs as keepalive
traffic. Its raw sequence, acknowledgment, flags, checksums, timestamps
and payloads matched the inspector on every TCP record. The
[independent row check](idle.awk) counts all eight pairs from those
fields. It allows 50 ms early and 400 ms late in capture timestamps.
[Endpoint tests](../../stack/endpoints/tcp_window/tests.omg) use
exact millisecond boundaries.

## Run both families

Use the [TAP prerequisites](README.md), Bash, GNU make, iproute2,
socat, dd, TShark and dumpcap. Run as a regular user with private
user and network namespaces available. The [launcher](idle.mk)
checks that it started with only loopback and no routes, creates
one exclusive TAP and rechecks the connected routes. It uses only
documentation addresses. Do not attach the TAP to an outside link.

```sh
make inspect
make -f tests/tcp_linux/idle.mk run IP_VERSION=4
make -f tests/tcp_linux/idle.mk run IP_VERSION=6
```

The lab prints a new evidence directory containing `idle.pcap`,
`station.log`, peer logs and the capture counters. It allows up to
256 frames and requires no reported dumpcap drops. Inspect the
normalized rows under `build/tcp-idle-4.tsv` and `build/tcp-idle-6.tsv`
along with the corresponding `.wireshark` output. To run the TShark
comparison alone, use `make -f tests/tcp_linux/idle.mk verify IP_VERSION=4 CAPTURE=tests/tcp_linux/idle-4.pcap`.
A missing probe or a missing peer FIN fails verification.
