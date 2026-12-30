# Two applications sharing a Cathedral network device

Start at [main.omg](main.omg). A supervisor resolves `omega.invalid`,
requests `/fast` and verifies `pong`. A second application requests
`/slow` and withholds its first page acknowledgement. The applications
have separate IPC rights, socket accounts and deadlines. Only the
[provider](provider.omg) has the device. The fast request must finish
even while the slow receive window is zero.

This optional [bundle](bundle.env) runs one ELF three times. The
[concurrent guest](../concurrent/) exercises two responses on a single
application channel. Use this example to test independent readers.

## Follow one request

| Event | Decision | Evidence |
| --- | --- | --- |
| The supervisor launches the provider | [start](main.omg) transfers the provider's half of two one-way channels. The supervisor keeps its own launch control channel | Both applications check that the kernel denies device access |
| The lease comes up | [broker.start](../cathedral/service/broker.omg) obtains a lease, probes the address and completes one brokered DNS exchange | [resolve](main.omg) requires the expected address before it transfers the other endpoints to the slow child or sends a START |
| A reader asks to start | [begin](provider.omg) chooses the fixed GET and tuple from the channel role | One socket and 1200 queued send bytes per owner. Only the lab endpoint at 10.0.2.2 port 18181 is admitted |
| The device delivers a frame | [drive](provider.omg) admits one frame, checks each reader once and polls one round-robin output | [pump](../cathedral/service/pump.omg) checks scope, slot and generation. Each first GET is omitted to require independent retransmission |
| A response page is available | [issue](control/credit.omg) spends the sole outstanding credit for that reader | A withheld ACK stops its socket reads. Other reads and both TCP timers can advance |
| A reader acknowledges | [receive](control/credit.omg) requires matching tag, cumulative bytes and page count on that channel | A valid ACK restores credit. A stale or malformed ACK rejects that request |
| A request stops | [retire](provider.omg) checks active count, high water mark, requested and delivered bytes, cancellations and denied access after revocation | A final record is acknowledged before closing that sender. A disconnected reader gets no record |

The dedicated HTTP channels use a fixed capability per launch. They
do not accept addresses, paths, owner IDs, device handles or additional
requests. DNS still uses Cathedral's network broker. HTTP uses the
[Cathedral shared-page helpers](https://github.com/CathedralOS/Cathedral/blob/65172782ec4fe021eda8d824b36bb743a72b5d00/source/platform/services/network/ipc/page.omg)
directly and the [socket service](../../stack/sockets/) enforces owner
quotas. A control record is eight 64-bit words comprising the request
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

## Run

With Network's usual compiler and the [sibling Cathedral checkout](../cathedral/),
check the staged entry and native/Psi tests.

```bash
make -f examples/cathedral/Makefile check GUEST=sharing
```

Prepare the separate [guest toolchain and kernel](../cathedral/README.md#build-the-kernel).
Install nginx and TShark. Set `NGINX_BIN` if necessary. From the same
shell run the private QEMU boots.

```bash
make -C "$NETWORK" -f examples/cathedral/Makefile smoke GUEST=sharing
```

| Boot | Slow reader | Expected supervisor return |
| --- | --- | ---: |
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
window, the fast FIN, and either reopening, reset or silent teardown.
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

The checked-in [allowed](allowed.pcap), [cancelled](cancelled.pcap)
and [disconnected](disconnected.pcap) traces contain only the isolated
lab exchanges. From Network's root run the following.

```bash
make inspect
make -f examples/sharing/peer.mk replay
```

The replay selects the connections by SYN source port, verifies the
zero window before the fast FIN and exports all three fast bodies.
Only the resumed stream can export its complete slow object. Both
interrupted objects must fail with status 9 and no output bytes.

| Recording | Slow SYN | Fast SYN | Zero window | Fast client FIN | Next slow action |
| --- | ---: | ---: | ---: | ---: | --- |
| allowed | 15 | 17 | 27 | 34 | Record 36 opens 1200 bytes and record 37 opens 2400 |
| cancelled | 15 | 17 | 27 | 34 | Record 36 resets the stream |
| disconnected | 14 | 16 | 26 | 33 | No reset or window update |

Inspect the window changes or save the successful body.

```bash
build/inspect/inspect examples/sharing/allowed.pcap --follow 15 --sequence
build/inspect/inspect examples/sharing/allowed.pcap --follow 15 --object 1 >build/slow.body
```
