# Two applications sharing a Cathedral network device

Start at [main.omg](main.omg). A supervisor resolves `omega.invalid`,
requests `/fast` and validates a short text reply or a live event stream.
A second application requests
`/slow` and withholds its first page acknowledgement. The applications
have separate IPC rights, socket accounts and deadlines. Only the
[provider](provider.omg) has the device. The fast request must finish
even while the slow receive window is zero.

This optional [bundle](bundle.env) runs one ELF three times. The
[concurrent guest](../concurrent/) exercises two responses on a single
application channel. Use this example to test independent readers.
For Linux TCP directly on Ethernet, including live neighbor eviction
and packet loss, see [the isolated TAP trial](tap.md) for IPv4 or
[the IPv6 run](tap.md#ipv6-with-a-linux-router).
For applications that write their own requests and can reconnect, see
[the stream guest](../streams/).

## Follow one request

| Event | Decision | Evidence |
| --- | --- | --- |
| The supervisor launches the provider | [start](../cathedral/service/tasks.omg) transfers the provider's half of two one-way channels. The supervisor keeps its own launch control channel | Both applications check that the kernel denies device access |
| The address becomes usable | [broker.start](../cathedral/service/broker.omg) receives a lease or router advertisement, probes the address and completes one brokered DNS exchange | [resolve](../cathedral/service/tasks.omg) requires the expected address before it transfers the other endpoints to the slow child or sends a START |
| A reader asks to start | [begin](provider.omg) chooses the fixed GET and tuple from the channel role | One socket and 1200 queued send bytes per owner. Only the lab peer for the selected family, `10.0.2.2` or `2001:db8:1::2`, is admitted on port 18181 |
| The device delivers a frame | [drive](provider.omg) admits one frame, checks each reader once and polls one round-robin output | [pump](../cathedral/service/pump.omg) checks scope, slot and generation. Each first GET is omitted to require independent retransmission |
| A response page is available | [issue](control/credit.omg) spends the sole outstanding credit for that reader | A withheld ACK stops its socket reads. Other reads and both TCP timers can advance |
| A reader acknowledges | [receive](control/credit.omg) requires matching tag, cumulative bytes and page count on that channel | A valid ACK restores credit. A stale or malformed ACK rejects that request |
| A request stops | [retire](provider.omg) checks active count, high water mark, requested and delivered bytes, cancellations and denied access after revocation | A final record is acknowledged before closing that sender. A disconnected reader gets no record |

The dedicated HTTP channels use a fixed capability per launch. They
do not accept addresses, paths, owner IDs, device handles or additional
requests. DNS still uses Cathedral's network broker. HTTP uses the
[Cathedral shared-page helpers](https://github.com/CathedralOS/Cathedral/blob/65172782ec4fe021eda8d824b36bb743a72b5d00/source/platform/services/network/ipc/page.omg)
directly and the [socket service](../../stack/sockets/) enforces owner
quotas. A [control record](control/) is eight 64-bit words comprising the request
tag, explicit [action number](control/credit.omg), cumulative bytes and
pages, then four zero words. The tag alone conveys no authority. Retire
both endpoints after a single request.

Each request allows 64 pages and 8448 bytes, including the HTTP header.
One page holds at most 1200 bytes. A five-second page deadline and an
18-second request limit bound the provider's work. The provider releases
the socket before trying a terminal notification and gives up after
three seconds without acknowledgement. The enclosing task budget uses
a 40-second clock deadline. The provider samples the guest clock once
per round and uses timed IPC polls. It still polls the virtual device.
This is a small fixed workload on an isolated cleartext network.

## Follow the subscriber

The fast client offers `text/event-stream` and `text/plain` and disables
caching. The [consumer](consumer.omg) waits for one unambiguous MIME
field. For plain text it verifies `pong`. For an event stream the
[subscriber](control/subscription.omg) feeds each new body byte once
to the [same event decoder](../events/subscription/feed.omg) used by
the [reconnecting application](../events/). This launch grants one
attempt. It cannot follow another URL or reconnect.

The peer sends the fast HTTP response in 192-byte increments. A progress
event with ID `first` must arrive before the response completes, while
the other application still holds its first page. A comment spans pages
before the message with ID `second`. The pressure case extends the
comment past the subscriber's 256-byte budget. The observer stops after
one event and cancels the fast socket. A second Content-Type field also
triggers cancellation, before dispatch. A cancellation requires a
terminal acknowledgement before the slow reader resumes.

The subscriber budget counts entity bytes offered to the event decoder.
A page can contain more. The HTTP owner still charges the entire page
against its own limit and discards the unread suffix on cancellation.
TCP acknowledgements count bytes received on the wire, including headers.

## Run

With Network's usual compiler and the [sibling Cathedral checkout](../cathedral/),
check the staged entry and native/Psi tests.

```bash
make -f examples/cathedral/Makefile check GUEST=sharing
make -f examples/cathedral/Makefile check GUEST=sharing IP_VERSION=6
```

Prepare the [guest toolchain and kernel](../cathedral/README.md#build-the-kernel).
Install nginx and TShark. Set `NGINX_BIN` if necessary. From the same
shell run the private QEMU boots.

```bash
make -C "$NETWORK" -f examples/cathedral/Makefile smoke GUEST=sharing
```

| Boot | Slow reader | Expected supervisor return |
| --- | --- | ---: |
| stream | Verify the full file after the subscriber receives both events | 0 |
| pressure | Verify the full file after the subscriber stops at byte 256 | 24 |
| ambiguous | Verify the full file after the subscriber rejects duplicate Content-Type | 24 |
| allowed | Resume after 3.5 seconds and verify 8192 bytes | 0 |
| refused | Refuse DNS answer before starting HTTP or launching the reader | 12 |
| cancelled | Send CANCEL while the page is outstanding | 18 |
| expired | Hold credit for 6.5 seconds, beyond the five-second limit | 19 |
| stale | Acknowledge stale zero counts | 20 |
| disconnected | Close both endpoints while the fast socket is still live | 23 |

The [fixture](peer.mk) varies the first byte of the slow body. Only
the [reader](consumer.omg) interprets it to delay or stop its own
request. The pinned nginx response starts the body within 224 bytes.
On the QEMU link three 1440-byte segments minus this first 224-byte page
fill the 4096-byte receive ring. TShark independently confirms zero
window, fast FIN or reset, and either reopening, reset or silent teardown.
For the two rejected subscriptions it checks the advertised media and
length plus one fast RST+ACK at relative sequence 133. Pressure stops
at acknowledgement 577 and ambiguous media at 385.
For cancellation, expiry and stale counts the lab requires one RST+ACK
on the interrupted stream at relative sequence 69 and acknowledgement
4321. A lost caller instead releases local state immediately without
sending any new frame on its behalf.

QEMU user networking proxies TCP. The [nginx log](nginx.conf) can
record all 8192 bytes sent even if only 4320 bytes of the HTTP response
cross the virtual link. A guest reset does not prove delivery to the
host application. Check the packet capture, service accounts and reader
result together.

## Replay without QEMU

The [six TAP captures](tap.md) also exercise DHCP, SLAAC, ARP, NDP and
direct Linux TCP. The checked-in [allowed](allowed.pcap), [cancelled](cancelled.pcap)
[disconnected](disconnected.pcap), [stream](stream.pcap),
[pressure](pressure.pcap) and [ambiguous](ambiguous.pcap) traces
contain only the isolated
lab exchanges. From Network's root run the following.

```bash
make inspect
make -f examples/sharing/peer.mk replay
```

The replay selects connections by SYN source port and checks each
window reopening. In user-mode traces it requires a zero window before
the fast FIN or reset. [Linux timing can differ](tap.md).
For both directions it compares complete exported objects byte for byte.
An incomplete object must fail with status 9 and no output bytes.

| Recording | Slow SYN | Fast SYN | Zero window | Fast client FIN or RST | Next slow action |
| --- | ---: | ---: | ---: | ---: | --- |
| allowed | 15 | 17 | 27 | 34 | Record 36 opens 1200 bytes and record 37 opens 2400 |
| cancelled | 15 | 17 | 27 | 34 | Record 36 resets the stream |
| disconnected | 14 | 16 | 26 | 33 | No reset or window update |
| stream | 14 | 16 | 26 | 33 | Record 35 opens 1200 bytes |
| pressure | 14 | 16 | 26 | 31 | Record 32 opens 1200 bytes |
| ambiguous | 15 | 17 | 28 | 31 | Record 32 opens 1200 bytes |

Inspect the window changes or save the successful body.

```bash
build/inspect/inspect examples/sharing/allowed.pcap --follow 15 --sequence
build/inspect/inspect examples/sharing/allowed.pcap --follow 15 --object 1 >build/slow.body
```

## Build and verification

[Network b9f106b](https://github.com/CathedralOS/Network/commit/b9f106b8366714c072776e9e9282c38f0cc54b83)
produced the three subscription captures and verified all nine shared
boots with the return codes shown above. Its inspector and guest sources
used that same commit. The guest used the Cathedral and Omega revisions
below. The layout counted 1056 package edges. The staged platform stayed
unchanged and all seven control tests passed on native and Psi. The
314736-byte ELF had SHA-256
`2284206ef0b91ac7fbf58d1c9c935e6da8fb243287917d937b8195fa24afbe79`
and the staged manifest had SHA-256
`4721dd68ac4328af3cb5ffe55a17bae1f02462b0037ded47247b732164a509fb`.
The build and manifest digests were rechecked after all nine boots.

### Earlier six-boot profile

[Network 7847dd4](https://github.com/CathedralOS/Network/commit/7847dd49553f9213f039ff6db32c8e0987260415)
used Cathedral `65172782ec4fe021eda8d824b36bb743a72b5d00`,
the guest Omega compiler and library at
`e1b53fc4de40737f5fd1a0b9bbd7af8f96fcf3e2`, and
[the historical host utilities](https://github.com/CathedralOS/Network/blob/9267b6dd1bc05144897f80a12477699d733965a1/examples/cathedral/README.md#build-the-kernel)
from Cathedral `9594cd9f30395574b0c4a4ab8cbbe67e22373b6e`.
The verification host ran nginx 1.26.3, dnsmasq 2.91, TShark 4.4.19
and [the window-aware inspector](https://github.com/CathedralOS/Network/commit/b26864d91cb3ded89beca4f1aa8811b1319aaf74).
QEMU 10.0.13 used the same unmodified x86-64 EFI kernel in each run.

| Profile | ELF bytes | Layout edges | Boot returns in order |
| --- | ---: | ---: | --- |
| Shared provider | 302448 | 1050 | 0, 12, 18, 19, 20, 23 |
| Direct with DNS loss | 290160 | 1039 | 0, 12, 14, 0, 12, 13 |
| Concurrent | 290160 | 1041 | 0, 12, 14, 16, 0 |
| EventSource | 302448 | 1046 | 0, 12, 15, 15 |
| Chromatic | 429424 | 1049 | 0, 12, 14, 15, 13, 15, 15, 13 |

All 29 boots produced the expected result. Each build passed the
Cathedral layout and boundary checks, kept the platform source
unchanged and passed 31 adapter, 15 socket and six service tests on
native and Psi. The shared profile also passed four credit tests.
The saved manifests and artifact digests were checked after each run.

For the shared provider, the staged manifest had SHA-256
`338770ae2473e576f9f7645db3436dbfc6a2d752261de4beab94ca8063f5a4e5`
and the ELF had SHA-256
`36e9a48b86f9dfe94832e679452740b2384c75df98f1c55ec5239d6e8fb98263`.
These identify the recorded run. Build paths and artifact hashes may
change on another machine.
