# Serve an HTTP asset between two Cathedral guests

A reader requests a path its peer refuses. It retries with the one
approved URL on a new TCP connection, stops reading until the window
closes, then drains and verifies an 8192-byte response. Both VMs run the
same kernel and bundle. The only link is a private Unix socket between
two QEMU Ethernet devices. There is no host HTTP service.

## Check the recorded wire

Run from the Network root with the [normal toolchain](../../../README.md).

```sh
make inspect
make -f examples/streams/guests/http.mk replay
build/inspect/inspect examples/streams/guests/http-4-alice.pcap \
    --tsv tcp.src_port,tcp.dst_port,tcp.flags,tcp.window,tcp.ack,tcp.payload \
    --where 'tcp && tcp.window==0'
```

The [link checks](capture.mk) compare complete Ethernet bytes at the two
stations, accounting for independent packet clocks. They check approved
addresses and ports, ARP or NDP, and the same limited [firmware
traffic](README.md#boot-and-compare) as the paired Chat exercise.
The [HTTP checks](http.mk) reconstruct both directions of each stream
from its SYN. Each request and response must match expected bytes,
including every header. The window must reach zero after 4096 response
bytes, elicit a one-byte probe and reopen. Both connections require
both FINs and a final ACK. A reset fails the check.

## Trace an application request

1. The [supervisor](main.omg) spawns a [provider](provider.omg) with
   one device. The local station's MAC selects one of two
   [configured addresses](../../cathedral/service/direct.omg) and the
   worker's launch argument. Both sides require a solicited neighbor
   response from the pinned peer before using its mapping.
2. The [worker](../../resources/reader/main.omg) gets two channel
   endpoints and a clock. Argument 1 selects the reader and 2 selects
   the server. Neither task has a NIC or access to raw socket handles.
   The supervisor holds no device.
3. Alice connects from port 41910 to Bob's 18184. She requests
   `http://omega.invalid:18184/other`. The [server](../../../integrations/cathedral/http/#serve-one-fixed-resource)
   accepts a connection from Alice, compares the GET against the sole
   configured request and sends a 64-byte 403 with no body. Alice must
   observe the refusal and a clean close.
4. Bob closed first. He must keep TCP state to answer a repeated FIN,
   but his worker needs its one socket credit back. On READY the
   provider [returns the TIME_WAIT socket](../../../stack/sockets/#give-a-worker-its-socket-credit-back-after-fin)
   to the same listener account. A new generation makes the worker's
   old handle stale. The worker sends CLOSE and can now accept again.
5. Alice connects from port 41911 and requests `/asset` at the same
   origin. She parks for 400 ticks on the 100 Hz guest clock. Bob sends
   the 100-byte header and begins the body. His outstanding send budget
   fills behind Alice's closed window. He checks READY before offering
   more bytes. After Alice resumes, Bob's worker must observe a blocked
   write turn followed by successful progress. Alice checks the status,
   length, every occurrence of `resource` and closure.
6. Both providers require two opens, two closes and exact byte totals
   without a cancelled worker socket. Bob must have retained both
   TIME_WAIT sockets under his listener account. The provider explicitly
   revokes that account at teardown, leaving both tuples unavailable
   for immediate reuse. Both supervisors must collect both tasks.

## Limits and trust

| [Permit](http.omg) | Alice | Bob |
| --- | --- | --- |
| IPv4 | `192.0.2.1` | `192.0.2.2` |
| IPv6 | `2001:db8:2::1` | `2001:db8:2::2` |
| MAC | `52:54:00:12:34:56` | `52:54:00:12:34:57` |
| Outbound application bytes | 192 | 8356 |
| Read budget including one byte for EOF detection | 8357 | 193 |
| Required bytes read | 8356 | 192 |

Each 24-second permit allows two streams, one at a time, with 1024
unacknowledged application bytes and an IPC rate limit of 65,536 bytes
per second. Bob's separate provider account has three sockets, enough
for the listener, one retained connection and another handshake, or
the listener and two retained connections. Its backlog holds one child
for up to four seconds. The two providers enforce the peer address,
service and byte limits. The server worker enforces the HTTP policy.
The host, hypervisor, static configuration and bundles are trusted.
The Ethernet link is cleartext. MAC filtering and fixed sequence
numbers are suitable only for this isolated fixture. There is no
resolver, remote authentication, arbitrary file service or upstream
route.

The fixture revokes at shutdown without waiting 120 seconds. The
[transport tests](../../../stack/sockets/tests.omg) separately check
natural expiry, a repeated FIN and timer restart, the original worker
deadline, unread data, grant revocation, stale handles and an owner
without spare socket credit.

## Boot and compare

Use the [paired Chat setup](README.md#boot-and-compare), including a
clean checkout, the historical Omega toolchain and Cathedral at
`6fc011b44ab36de69e11712d486684b43dc1a948`.

```sh
make -f examples/cathedral/Makefile verify-http-pair
```

The target builds fresh guest binaries and runs one pair for each
address family in an isolated network namespace. It requires no TAP.
See `pair-4.log` and `pair-6.log` in the printed lab directory.
During a live run the check also compares every TCP segment against
TShark and requires the serial results from both VMs. Only a live run
checks the pause duration, worker decisions, rights and account cleanup.

## Recorded boots

Network `95b8ff3e55403425c7597eece196a9c660df227d` passed 123 native/Psi
comparisons per family with the guest pins above. The supervisor and
provider shared a 281,968-byte ELF. The reader and server used identical
105,840-byte worker images. All four VMs returned zero. Each capture
contains two one-byte probes while the reader advertised zero credit.

| Family | Reader | Server | Ethernet frames per side |
| --- | --- | --- | ---: |
| IPv4 | [Alice](http-4-alice.pcap) | [Bob](http-4-bob.pcap) | 81 |
| IPv6 | [Alice](http-6-alice.pcap) | [Bob](http-6-bob.pcap) | 80 |

Timing can change probe, neighbor and firmware frame counts. The same
build also passed the eight paired Chat boots across the two families,
including refusal to launch a worker on an unlisted station.
