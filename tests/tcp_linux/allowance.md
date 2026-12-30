# Total socket bytes on a grant

The [Omega station](allowance.omg) opens three streams to independent
Linux servers. It sets a [cumulative allowance](../../stack/sockets/#total-payload-limits)
of seven bytes out and six bytes in on owner 1. Owner 2 has no cumulative
limit. Both grants allow just one socket and three pending bytes each.

| Linux port | Owner | Offered by application | Received by Linux | Linux response | Delivered to application |
| --- | --- | --- | --- | --- | --- |
| 18181 | 1 | `abc` | `abc` | `ok` | `ok` |
| 18182 | 1 | `defghij` | `defg` | `done!` | `done` |
| 18183 | 2 | `parallel` | `parallel` | `granted` | `granted` |

The first connection closes before the next two open. Owner 1 receives
a new generation in the same slot. A write through the previous handle
must fail. With four outgoing bytes left, the next stream accepts
`def`, waits for an ACK, then accepts only `g`. A further attempt to
write `hij` returns `Denied`. The reply ends in an extra byte. TCP
receives and acknowledges it but the application cannot read it.
The station checks the unread byte count after FIN, verifies both
denials and explicitly aborts that connection. Linux can observe a
reset while draining the socket. Owner 2 transfers all its bytes
through the same service and closes normally. Both owners finish
with zero active sockets.

## Replay the two traces

The [IPv4](allowance-4.pcap) and [IPv6](allowance-6.pcap) records
include three handshakes per run, TCP sequence wrap, two orderly closes
and one client reset. The [checker](allowance.awk) compares payload
intervals and closure on each tuple. Sequence numbers account for the
SYN before the first byte. These short local runs expect no losses
or duplicates. Packet evidence shows the wire bytes. Application
acceptance and credit require the live station assertions.

```bash
make inspect
make -f tests/tcp_linux/allowance.mk replay
```

## Repeat against Linux

Use an ordinary Linux x86-64 user with unprivileged user and network
namespaces, access to `/dev/net/tun`, iproute2, Bash, GNU Make and
coreutils, socat, dumpcap, TShark and the pinned Omega compiler and
library. From the repository root run

```bash
make inspect
make -f tests/tcp_linux/allowance.mk compare
```

Each run creates a new user, network and PID namespace. The
[TAP guard](tap.mk) requires loopback alone before the station starts
and only loopback plus the test TAP and its connected subnet afterwards.
No external route, bridge or host listener is used. The
[driver](allowance.mk) compares three receiver files, checks capture
drops and compares the Network inspector with TShark, including raw
TCP sequence numbers and checksums. It prints the directory containing
the packet capture, receiver files and process logs.

The recorded runs used Omega `b74e4359739bf9552b03f121240c735c51a1c224`
and the socket implementation in `b7a7871f`. The lab uses fixed,
synthetic messages and predictable initial sequence numbers.
