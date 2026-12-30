# A reproducible socket capture

Run from the repository root with the pinned Omega toolchain on Linux.
No network access, tap device, packet capture permissions, guest kernel
or system clock is needed.

```sh
make inspect
make -f examples/simulation/Makefile replay
trace=build/simulation/socket-lab.pcapng
build/inspect/inspect "$trace" --metadata
build/inspect/inspect "$trace" --follow 9 --http
build/inspect/inspect "$trace" --follow 9 --object 1
```

The replay compares two native runs and a Psi run byte for byte. With
TShark and jq installed, run `make -f examples/simulation/Makefile compare`
to check all frame lengths, interfaces, transport source ports and packet
comments. This also checks checksums, the GET retransmission time and the
exported HTTP response against TShark.

## Read the trace

Four independent [socket services](../../stack/sockets/) run over two
[simulated cables](../../stack/simulation/topology/). The monitor on each cable
sees both directions at the sender before any wire loss. Interface
statistics describe the monitor. A dropped frame appears in the capture
with a comment. It does not increment the monitor's drop count.

| Frames | Observation |
| --- | --- |
| 1–8 | Both ends resolve their neighbors with ARP and IPv6 NDP |
| 9–12 | The IPv4 TCP handshake overlaps a complete IPv6 UDP echo |
| 13 | The client sends a GET with the handshake ACK. The link drops the frame |
| 14–15 | The server repeats its SYN-ACK. The client retransmits the 56 request bytes at 1.012 s |
| 16–19 | The listener's accepted socket returns one response. Both sides shut down |

[main.omg](main.omg) drives the clock, polls output and schedules the
explicit drop. Each tick is one millisecond. Both cables have two ticks of
propagation delay and different directional rates. [peer.omg](peer.omg)
installs grants, routes and fixed endpoints and checks each application
message. [trace.omg](trace.omg) writes the two named interfaces, frames and
final statistics into a 32 KiB buffer. Only the entry point writes to
standard output. The lab stops after the last ACK with no frames in flight.
It does not wait for TCP time-wait to expire. The application messages
fit one segment each, so the fixture checks the expected read size directly.
