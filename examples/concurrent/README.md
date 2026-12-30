# Concurrent HTTP in a Cathedral guest

One device-free application asks for two files. The device owner
opens two sockets before processing either response. The application
checks the fast reply while the slow transfer is pending. If that
transfer stalls, its deadline discards its partial response and preserves
the completed fast result.

The fixture uses one authenticated IPC flow for the pair, two cleartext
HTTP connections and the [same launch grants](../cathedral/bundle.env) as
the default guest. Only the provider receives the device. The workloads
run against nginx on isolated loopback. They grant no desktop access.

## Follow a request

| Event | Decision | Next owner |
| --- | --- | --- |
| The supervisor starts | [main.omg](main.omg) resolves the fixed name | [begin](../cathedral/service/responses.omg) sends the exact two paths after the address check |
| The provider receives the page | [Broker](../cathedral/service/broker.omg) verifies grants, binding and peer address | [Pair](../cathedral/service/pair.omg) checks both paths before admitting either socket |
| A frame or timer arrives | [Socket dispatcher](../../stack/sockets/driver.omg) rotates pending output | [Pump](../cathedral/service/pump.omg) matches scope, slot and generation before transmission |
| An HTTP prefix is available | [Pair](../cathedral/service/pair.omg) rotates reads and binds the bytes to a resource | [Response reader](../cathedral/service/responses.omg) advances only that parser and acknowledges cumulative counts |
| A transfer ends | [next](../cathedral/service/responses.omg) reports a completion or timeout | [observe](main.omg) checks the fast body before waiting again |

The two sockets share the 1200-byte send budget. Each response page
has a [two-byte prefix](../cathedral/service/resource_page.omg) and
at most 1198 bytes of HTTP. The limit of 64 pages and 8448 bytes
covers both responses, their prefixes and terminal markers. Wait for
each resource's own close marker before using it. The last terminal
event also requires matching final byte and page counts. Retire the
channel on failure.

The [kernel IPC channel](https://github.com/CathedralOS/Cathedral/blob/65172782ec4fe021eda8d824b36bb743a72b5d00/source/kernel/core/ipc/channels.omg#L219)
holds one message. The client deliberately leaves its final denied
control reply queued and yields. The provider's final accounting record
must wait for the previous reply to drain. It yields and retries only
on `WOULD_BLOCK`, with at most 64 attempts inside the original deadline.
Both account records and close replies are checked in order.

The provider checks that its account reached two live sockets. It
compares the two writes and total reads against request sizes and
delivered bytes, requires zero active sockets, then revokes the
account and tests both handles. The first GET frame of each connection
is intentionally omitted before submission to exercise independent TCP
recovery. The slow socket has an eight-second deadline inside the
30-second session. Cancellation reclaims its local state. The fixture
does not send a TCP reset on cancellation.

## Run

Use a [sibling Cathedral checkout](../cathedral/) and Network's
pinned Omega for the source and native/Psi checks.

```bash
make -f examples/cathedral/Makefile check GUEST=concurrent
```

The [pure tests](../cathedral/service/tests.omg) cover interleaved input,
early and repeated closes, invalid ordinals, timeout before a sibling
completes, malformed media types and resource limits.

Prepare the [guest toolchain and kernel](../cathedral/README.md#build-the-kernel).
Install nginx, TShark and Linux iptables with the statistic match. Set
`NGINX_BIN` if nginx is outside PATH. Run from that same shell.

```bash
make -C "$NETWORK" -f examples/cathedral/Makefile smoke GUEST=concurrent
```

| Boot | Peer and expected guest decision | Return |
| --- | --- | ---: |
| `allowed` | Validate `pong`, then 2048 bytes from the throttled path | 0 |
| `refused` | DNS returns an unapproved address and neither connection opens | 12 |
| `altered` | Verify the fast body and reject a changed last byte in the slow body | 14 |
| `stalled` | Verify the fast body before the provider cancels the slow socket | 16 |
| `dropped` | Recover after losing a Linux SYN-ACK and verify both bodies | 0 |

[nginx](nginx.conf) limits the slow path to 640 bytes per second or
50 in the stalled run. For the dropped case, the [guest recipe](../cathedral/guest.mk)
uses an input rule on the private namespace's loopback interface to drop
one SYN-ACK from nginx. This loss occurs between Linux and the QEMU
proxy. The guest capture shows the emulated link. Check
`dropped-drops.log` for the independent host-side drop count.

[Peer checks](peer.mk) compare the access log, captured handshakes,
closure order, checksums, exact exported bodies and the order of serial
messages. The fast response must be verified before the provider
reports release or timeout. The shared channel still has one outstanding
page at a time. A stalled supervisor can block both streams. The lab
uses one application and one fixed set of resources. For independent
page credits and cancellation across two applications, see
[the sharing profile](../sharing/).

## Replay without a guest

The checked-in [allowed](allowed.pcap) and [stalled](stalled.pcap)
captures are QEMU filter dumps from these private synthetic runs. They
contain only the lab traffic. Run from the Network root with the usual
compiler.

```bash
make inspect
make -f examples/concurrent/peer.mk replay
build/inspect/inspect examples/concurrent/stalled.pcap --follow 16 --http
build/inspect/inspect examples/concurrent/stalled.pcap --follow 18 --object 1
```

| Capture | Slow SYN | Fast SYN | Fast server FIN | Slow server FIN |
| --- | ---: | ---: | ---: | ---: |
| allowed | 15 | 17 | 24 | 36 |
| stalled | 16 | 18 | 25 | absent |

Both fast bodies export as `pong`. The stalled direction has 500 bytes
of HTTP including headers, lacks a complete message and must refuse
object export with status 9 and no output. The allowed slow direction
exports all 2048 bytes. The replay discovers the initial records from
the port fields. Live frame numbers can vary between boots.

## Build and verification

[Network 34be3aa](https://github.com/CathedralOS/Network/commit/34be3aabc618464cf9cac967fa21cd3d9fbe5f25)
used Cathedral `65172782ec4fe021eda8d824b36bb743a72b5d00`, Omega
`e1b53fc4de40737f5fd1a0b9bbd7af8f96fcf3e2` and the separate
[host utilities](https://github.com/CathedralOS/Network/blob/9267b6dd1bc05144897f80a12477699d733965a1/examples/cathedral/README.md#build-the-kernel). All four
x86-64 profiles used the same EFI image and unchanged platform sources.
Both 120-entry gate tables and the source layout passed. Native and Psi
agreed on 31 adapter, 12 socket and six service tests.

| Profile | ELF bytes | Layout edges | Boot returns in order |
| --- | ---: | ---: | --- |
| Concurrent | 290160 | 1041 | 0, 12, 14, 16, 0 |
| Direct with DNS loss | 290160 | 1039 | 0, 12, 14, 0, 12, 13 |
| EventSource | 302448 | 1046 | 0, 12, 15, 15 |
| Chromatic | 425328 | 1049 | 0, 12, 14, 15, 13, 15, 15, 13 |

The four concurrent boots that opened TCP each logged a retry after
the accounting channel filled. The dropped case recorded one 60-byte
SYN-ACK in the loopback input counter. The stalled case completed the
fast request before reporting cancellation.

The concurrent profile's staged manifest had SHA-256
`1cafa5122191dfa8f3a052674adeec7d4f8507f8f041e8fd0aecff6ce239b4a7`.
The guest ELF had SHA-256
`671fcbe3c84e2234f898cf5affbfd5b7d8a99763e452f2de99914459dfdd5d0b`.
The [short lab path](../cathedral/README.md#build-the-kernel) matters
for the larger Chromatic profile. A long scratch path produced a
65097-byte component receipt before the historical linker added its
own fields, overrunning its 65536-byte text limit. The documented
temporary lab produced a complete 60901-byte receipt.
