# Accept TCP connections in two guest applications

One Cathedral task owns the network device and a TCP listener on port
18185. Two workers serve Linux clients over preassigned authenticated
channels. Neither worker has the device, an address selection call or
the listener handle. This is a synthetic cleartext test. Only the
channel inside the guest authenticates application identities.

## Follow a connection

1. The [launcher](../../cathedral/service/tasks.omg) starts the same
   three roles as the [outbound example](../). The provider configures
   its address and answers a brokered question for `omega.invalid`.
   The supervisor verifies the answer before starting the other worker.
2. The [server](../server.omg) permits connections from one Linux IP.
   It admits at most two unclaimed sockets, each for at most four seconds
   after the SYN. The listener and worker grants expire in at most
   26 seconds or at the address deadline, whichever comes first.
3. The supervisor and delayed [worker](../worker.omg) each use the
   [stream client](../../../integrations/cathedral/streams/#serve-incoming-connections).
   OPEN reserves an attempt on the provider-defined service. READY
   claims a connection when one is established. The
   [socket service](../../../stack/sockets/#hand-an-accepted-connection-to-another-account)
   transfers ownership under a fresh generation. The worker gets one
   socket and four bytes of unacknowledged send credit. Each channel
   has its own 65536-byte-per-second permit.
4. The provider gives the first connection to the delayed reader, then
   visits both active channels once per pass. The reader consumes
   `HOLD` and sleeps eight seconds. Linux queues 8192 zero bytes.
   The provider acknowledges 4096 and advertises a zero receive window.
   Linux can enter persist while the last 344 bytes still fit. The
   [peer](connect.mk) waits for exactly 4096 bytes outstanding and a
   persist timer before opening another connection.
5. Linux port 28201 sends `ONE\n` and shuts down its write side.
   The supervisor must observe EOF **and** write credit. Its first
   eight-byte offer queues only four bytes. It sends the remainder
   when credit returns. Linux receives `one-ok\r\n`. Both sides
   finish while the first worker still has 4096 unread bytes.
6. On port 28202 Linux sends `TWO\n` and waits. The delayed worker
   cancels its own flow. This channel uses the provider's optional
   [reset policy](../../../integrations/cathedral/streams/#signal-an-early-close).
   Linux must see a reset on the held connection. Only after the reset
   does port 28202 half-close and receive `two-ok\r\n`.
7. A third connection on 28203 exchanges `END\n` and `end-ok\r\n`.
   The provider requires three normal closes, one cancellation,
   maximum occupancy of one socket per worker and exact worker
   accounts. It releases both broker grants for each worker and
   revokes the listener. No socket may remain active.

The order and fixed starting sequences are test choices. A service
selects its own scheduling, peer and sequence policies. The worker
loop polls READY with a tick pause and an absolute deadline. There is
no wildcard bind, application-chosen backlog or IPC extension.

## Replay without booting

Run from the Network root with the repository compiler.

```bash
make inspect
make -f examples/streams/incoming/peer.mk replay
read -r held zero first closed second reset done third final repeats <build/incoming-4.tsv.account
build/inspect/inspect examples/streams/incoming/ipv4.pcap --follow "$held" --sequence
build/inspect/inspect examples/streams/incoming/ipv4.pcap --follow "$second" --raw-b
```

The [checks](peer.mk) require the expected guest and peer addresses,
valid checksums, an exact held prefix, a full window before the first
short request and one reset between the second request and its FIN.
Every short request must precede its peer EOF. Each reply must follow
EOF, consist of two four-byte writes on the correct sequence and end
with a FIN acknowledged by Linux. An application read does not map
to a single segment. Broker counters and the independent replies
verify the application-facing behavior in the live run.

## Run against Linux

Use [the pinned guest tools and kernel](../../cathedral/README.md#build-the-kernel)
and [isolated TAP setup](../../sharing/tap.md). Use a regular user,
dnsmasq with DHCP and router advertisements, iproute2 including
`ss`, GNU coreutils, Bash with TCP redirection, socat and TShark.
The namespace contains only loopback and a private TAP with no default
route. The script checks the routes before starting QEMU and before
connecting. Use `SOCAT` for a nonstandard path.

Run the first command with Network's compiler. Use the guest compiler
and matching library for both TAP commands.

```bash
make -f examples/cathedral/Makefile check GUEST=streams ACCEPT=1 IP_VERSION=6
make -f examples/cathedral/Makefile tap GUEST=streams ACCEPT=1 IP_VERSION=4
make -f examples/cathedral/Makefile tap GUEST=streams ACCEPT=1 IP_VERSION=6
```

Look under each printed work directory in `build/network-guest/`.
Check `build.txt`, `streams.log`, `streams.pcap`, `streams/held.txt`,
`streams/held.error` and the three `streams/reply-*` files.
Compare `streams/incoming.tsv` with `streams/tshark.tsv`. The live
script checks every raw sequence, ACK, flag, window and payload byte.
The 80-second Linux client timeout and the guest deadlines remain
active even under CPU pressure.

## Recorded runs

Network [ca78152](https://github.com/CathedralOS/Network/commit/ca781526ae29e22a2236171571a3ff50cf1fce0c)
used Cathedral `cca8bf49a568db15db102940f8e359f5017e2a3a` and Omega
`e1b53fc4de40737f5fd1a0b9bbd7af8f96fcf3e2` for the kernel, tools,
inspector and guest. Both 404848-byte ELFs passed 84 native/Psi
comparisons per build. Linux 6.18.64 ran QEMU 10.0.13 with TCG,
dnsmasq, socat 1.8.0.3, GNU coreutils 9.7 and TShark 4.4.19.

| Capture | Held port, SYN and first zero window | First SYN to final ACK | Second SYN, held reset and final ACK | Third SYN to final ACK |
| --- | --- | --- | --- | --- |
| [IPv4](ipv4.pcap) | 42240, 14, 36 | 37–49 | 52, 65, 73 | 74–88 |
| [IPv6](ipv6.pcap) | 51942, 17, 39 | 40–52 | 53, 66, 74 | 75–87 |

Both captures show 4100 unique payload bytes to the stalled worker
including its four-byte request. No request bytes repeated. The last
field of each `build/incoming-*.tsv.account` counts repeated inbound
payload bytes. Retransmitted ACKs and FINs have no payload. Both
workers together consumed 16 bytes, queued 24 reply bytes and
relinquished all four child sockets. The socket and broker counters
are guest evidence. The captures alone cannot establish grant cleanup.
