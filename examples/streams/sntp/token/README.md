# Supply one public SNTP token over a leased serial port

An optional fourth task asks a Linux helper for one eight-byte
correlation token over a private QEMU serial path. A [device-free
SNTP worker](../) uses that token in the transmit field of exactly
one UDP request. The server echoes it in the origin field. This
exercises a separate capability and a real source of per-request
variation without introducing a new device API.

**All eight bytes are public.** The helper, host, QEMU, serial path,
launch policy and supervisor are trusted parts of this fixture.
The token appears in cleartext on the TAP and in the archived
captures. Anyone observing the link can copy it. This example offers
no secrecy, time authentication, attestation or protection against
host rollback. It is unsuitable for TLS keys or certificate decisions.
See the [guest HTTPS requirements](../../../cathedral/tls.md).

## Follow the handoff

1. The [opt-in launch](bundle.env) gives role 3 the existing COM2
   lease (device ID 0), 32 private pages, zero shared pages and
   a monotonic clock. Only role 1 owns the NIC. The supervisor
   and reader still have no device.
2. After address setup and bootstrap DNS, the supervisor starts the
   [supplier](../handoff.omg) with no transferred endpoints or
   launch loans. It requests a token on this child's private launch
   control channel. The child accepts only a 16-byte typed message
   for one request.
3. The [serial task](../serial.omg) uses the kernel's eight byte-wide
   UART registers, 115200 baud and 8N1. It resets both FIFOs, sends
   a zero delimiter followed by `CT1?`, and expects the four bytes
   `CT1!` followed by eight bytes encoding a nonzero word in
   network order. It checks line errors and refuses an extra buffered byte.
   The serial operation takes at most 150 ticks and 256 polling steps.
4. The [Linux runner](peer.mk) accepts up to 4095 bytes of terminal
   setup and loader output before the zero delimiter. OVMF and the
   guest loader can write on both UARTs. The runner forwards exactly
   four command bytes to the [one-shot Omega helper](main.omg).
   It calls the bundled Linux random provider using `getrandom`,
   emits only a complete response, then exits. It has no network,
   file or device service. Two private FIFOs connect the helper's
   standard streams to QEMU. The runner records the public reply.
5. Before sending the token through copied IPC, the child releases
   COM2 and verifies that a stale read returns a bad handle. The
   supervisor acknowledges, collects the child, then relays the word
   on the SNTP reader's own launch channel. The provider and resolver
   never receive the serial lease. The application uses the ordinary
   [SNTP client](../../../../clients/ntp/) and a connected UDP grant.
6. A failed handoff carries zero. The socket opens and closes with
   zero bytes sent or received. The worker never retries with the
   standalone fixture token. The provider verifies both counters,
   releases the unused grant and still completes both name lookups.

The IPC words are local launch messages. The first identifies
request (`0x4354313f`), reply (`0x43543121`) or acknowledgment
(`0x4354312e`). The second is 1 for request and acknowledgment,
the public token on success or 0 on refusal. The supplier and
supervisor wait at most 500 ticks for the exchange. The reader
waits at most 700 ticks for its relay. The clock advances at 100 Hz.

## Run

Use the same [SNTP prerequisites](../#run-the-guest) plus `mkfifo`.
Leave `CLOCK_TOKEN` unset to use the standalone three-task guest and
its fixed token. Only the explicit selection below adds the serial
grant, helper and second UART.

```bash
make -f examples/cathedral/Makefile check GUEST=streams SNTP=1 CLOCK_TOKEN=1 IP_VERSION=6
make -f examples/cathedral/Makefile tap GUEST=streams SNTP=1 CLOCK_TOKEN=1 IP_VERSION=4
make -f examples/cathedral/Makefile tap GUEST=streams SNTP=1 CLOCK_TOKEN=1 IP_VERSION=6
```

Each family uses one bundle in six fresh network namespaces. The
ordinary DNS bootstrap and both catalog lookups complete in every
case. The first two runs must supply different public tokens. The
negative cases use only synthetic data.

| Case | Serial reply | SNTP traffic | Worker exit |
| --- | --- | --- | ---: |
| observed | Complete | One request, stratum-8 reply | 0 |
| alarm | Complete | One request, leap alarm refused | 71 |
| malformed | Wrong header | None | 73 |
| zero | Zero word | None | 73 |
| partial | Header plus three bytes | None | 73 |
| absent | Disconnected Linux peer using QEMU null backend | None | 73 |

In `build/network-guest`, inspect `streams/request`, `streams/reply`,
`streams.pcap` and `streams.log`. Subsequent cases use a subdirectory
named after the case. The absent case creates no request or reply
files. [The checker](../peer.mk) requires the expected marker for
each failure and compares all observed UDP messages with TShark.

## Replay

```bash
make inspect
make -f examples/streams/sntp/peer.mk replay replay-token
```

`supplied.tsv` records the four successful helper outputs as
hexadecimal words. Replay compares each value with the actual request
and reply. For the other eight captures it verifies only the expected
DNS transactions after address setup. Captures cannot distinguish
the cause of a serial failure. The live checker uses the guest log
and helper records for that decision.

## Recorded runs

Network `55e93a1d3eefefd26e55467ceafd8adcea46ebe9`, Cathedral
`cca8bf49a568db15db102940f8e359f5017e2a3a` and Omega
`e1b53fc4de40737f5fd1a0b9bbd7af8f96fcf3e2` produced two
417136-byte guest programs. Each build passed 101 native and
interpreter comparisons. A Linux syscall count on the helper
observed one `getrandom` call for a valid command and zero for
an invalid one on both compiler revisions.

| Family | Case | Request | Reply | Guest round trip ms | Published Unix ms |
| --- | --- | ---: | ---: | ---: | ---: |
| IPv4 | observed | 16 | 17 | 50 | 1798652759861 |
| IPv4 | alarm | 16 | 19 | 40 | — |
| IPv6 | observed | 17 | 18 | 30 | 1798652954895 |
| IPv6 | alarm | 17 | 18 | 40 | — |

All eight refusals before transmission retained exactly the three
DNS exchanges. Every boot rejected the stale COM2 handle after release.
The [recorded tokens](supplied.tsv) matched four distinct wire values.
