# TCP timestamps across loss and wrap

The [Omega station](timestamps.omg) connects to a Linux server while
accepting a Linux client on the same TAP. Each socket belongs to a
different owner. Both carry 1,313-byte requests and byte-for-byte
echoes. Both close after receiving FIN. The station checks two closed
sockets, zero remaining, one retransmission and all four byte counts.

The [launcher](timestamps.mk) drops the first full 524-byte segment
from the Omega client at Linux INPUT. The TAP sees it before that
drop. Linux reports later bytes with SACK. Omega repeats only those
524 bytes, at the same sequence with a newer TSval. The Linux client
can finish its independent request while that gap is still open.

See [the recovery comparison](recovery.md) for an opt-in alternative
that repairs this specific short flight before the regular timeout.
The shared replay target also checks those four scenarios,
[three tail probe profiles](tail.md) and [duplicate ACK evidence](dsack.md).

## Check the captures

```sh
make inspect
make -f tests/tcp_linux/timestamps.mk replay
build/inspect/inspect tests/tcp_linux/timestamps-4.pcap --tsv tcp.seq,tcp.ack,tcp.options.timestamp,tcp.options.timestamp_echo --where 'tcp.port=49161'
```

These captures used Network `63964614d844c616fb08465c0bfe698f8af0621f`
with Omega `b74e435` on x86-64 Linux 6.18.64, socat 1.8.0.3 and
TShark 4.4.19. The Omega client offered TSval 4,294,967,295 and
sequence 4,294,967,280. Its data crossed both wrap points. The
independent listener child used sequence 700 and TSval zero.
These fixed test origins exercise edge values. For an application,
supply a fresh independent origin [for each connection](../../stack/sockets/#select-tcp-timestamps-per-socket).

| Capture | Linux drop count and IP bytes | First data packet and TSval | Retry packet and TSval | Child SYN+ACK | Child FIN |
| --- | --- | --- | --- | ---: | ---: |
| [IPv4](timestamps-4.pcap) | 1 × 576 | 5 at 0 | 28 at 1,000 | 11 | 26 |
| [IPv6](timestamps-6.pcap) | 1 × 596 | 6 at 5 | 30 at 1,005 | 12 | 28 |

Each capture contains 5,252 unique TCP payload bytes and 524 repeated
bytes. Linux also repeated a bare FIN on IPv6 at packets 17 and 18
before the next Omega ACK. The [row checks](timestamps.awk) count
such repeats only at the same end sequence before acknowledgment.
They require a matching peer TSval for each echo, valid checksums,
complete payloads in both directions, SACK evidence and both closes. Removing either the data retry or the last
client FIN fails replay. Fresh runs may vary in timing and number
of SACK reports. Both saved runs have two. The test requires at
least one.

## Record new evidence

Use the [TAP prerequisites](README.md), Bash, GNU make, iproute2,
socat, dd, dumpcap, TShark, iptables and ip6tables with the length
and statistic matches. Linux TCP timestamps and SACK must be enabled.
Use a regular user with user, PID and network namespaces and access
to `/dev/net/tun`. Leave the TAP disconnected from other networks.

```sh
make inspect
make -f tests/tcp_linux/timestamps.mk run IP_VERSION=4
make -f tests/tcp_linux/timestamps.mk run IP_VERSION=6
```

The [shared launcher](tap.mk) checks a fresh namespace with only
loopback and no routes. It checks again after adding one TAP with
one connected documentation prefix. The run is bounded to 25 seconds
and 256 records. The printed evidence directory contains
`timestamps.pcap`, `drops.log`, `dump.log`, process logs and the Linux
client's request and reply. The live check requires one matching
firewall drop and no capture drops. It compares raw TCP fields
and payloads against TShark on every packet. To repeat that comparison
on an existing capture, run

```sh
make -f tests/tcp_linux/timestamps.mk verify IP_VERSION=6 CAPTURE=tests/tcp_linux/timestamps-6.pcap
```
