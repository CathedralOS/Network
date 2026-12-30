# Recover from a smaller Linux forwarding hop

The [route-sized sender](throughput.omg) opens a TCP connection from
Omega to a Linux sink. Both advertise an MSS for a 1500-byte interface.
The Linux router between them forwards toward the sink through a
1280-byte veth. It reports the first overlarge packet by ICMP. The
station has to learn this smaller path while data is outstanding.

| Step | [IPv4 capture](pmtu-4.pcap) | [IPv6 capture](pmtu-6.pcap) |
| --- | --- | --- |
| Initial TCP payload | Frame 5, 1448 bytes with DF | Frame 7, 1428 bytes |
| Router reports MTU 1280 | Frame 6, Fragmentation Needed | Frame 8, Packet Too Big |
| Replacement payloads | Frames 7 and 9, 1228 and 220 | Frames 9 and 11, 1208 and 220 |
| Remaining writes | 1228, 1228, 192 | 1208, 1208, 252 |
| Linux sends `ok` | Frame 17 | Frame 19 |

The 12-byte timestamp option remains present. The 4096-byte stream
starts near sequence wrap. The packet on the first link and the
replacement data overlap there. Only the smaller packets reach Linux.
The sink reads exactly one [test block](throughput.md) through an
ordinary Linux TCP socket. The launcher compares its bytes. The sender
checks a single reduction on the open handle, the reduced segment
limit, 4096 bytes charged once, the two-byte reply, orderly close and
zero active or failed sockets.

## Replay the evidence

From the repository root, run

```sh
make inspect
make -f tests/tcp_linux/pmtu.mk replay
build/inspect/inspect tests/tcp_linux/pmtu-6.pcap \
  --tsv icmp.type,icmp.mtu,icmp.quote.length,icmp.quote.tcp.seq --where icmp.mtu
```

Each TAP capture includes one ICMP error reporting the smaller MTU.
Its quoted packet is a prefix of the original. The [checker](pmtu.mk)
checks the router and station addresses, ICMP type, code, checksum,
reported MTU, original addresses, protocol, length, ports and initial
data sequence. It requires a full 1500-byte packet before the quote
and a full 1280-byte packet after it. The [stream check](throughput.awk)
verifies exact content in the first attempt and again across the split,
ACK progress through wrap, the reply and both closes. The capture
records the TAP side only. The receiver's file comparison and the
socket charges require the live test.

## Run two private Linux networks

Use the [Linux lab prerequisites](README.md), socat, TShark, dumpcap
and a system allowing unprivileged user, network, PID and mount
namespaces with a private proc mount. Run as an ordinary user.

```sh
make -f tests/tcp_linux/pmtu.mk compare
```

Each run checks a fresh network namespace for only loopback and no
routes, then adds the exclusive `omega-lab` TAP. A child creates
another empty network namespace. The launcher checks both namespace
IDs and moves one end of a new private veth to the child. A private
proc mount makes its PID relative to this lab. Only after verifying
both link sets and routes does the launcher enable forwarding inside
the temporary router namespace. Neither side gets a bridge, default
route or access to any host interface.

| Link | Router | Other end |
| --- | --- | --- |
| TAP | 192.0.2.2 or 2001:db8:1::2 | Omega 192.0.2.1 or 2001:db8:1::1 |
| Private veth | 198.51.100.1 or 2001:db8:2::1 | Linux 198.51.100.2 or 2001:db8:2::2 |

The veth uses fixed IPv6 neighbor entries. In an early run with no
link-local addresses the veth could not resolve its neighbor and the
test stopped before TCP establishment. The TAP still exercises real ARP
or IPv6 neighbor discovery. A separate TShark pass checks the ICMP quote
and compares TCP fields, checksums and payloads against the inspector.

Three runs per family passed with Network
`d1d290e313bff65ae5efb7ab82c11693ab9dffda`, Omega
`b74e4359739bf9552b03f121240c735c51a1c224`, Linux 6.18.64, socat
1.8.0.3 and TShark 4.4.19. The captures here preserve the first pair.
Each test has a 42-second wall limit and a 512-packet capture cap.
Removing the original attempt, ICMP packet, either replacement, reply
or client FIN from either capture failed replay. The topology holds
the smaller hop constant. [Socket tests](../../stack/sockets/#use-the-route-mtu-for-tcp)
also check route replacement and rejected feedback.
