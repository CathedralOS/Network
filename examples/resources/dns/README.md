# Retry one truncated guest DNS answer over TCP

The [resource guest](../) can use one TCP connection to recover from a
matching UDP reply with the DNS TC bit. The client sends a single ordinary
DNS question on its existing Cathedral channel. Only the trusted
[provider](../service/provider.omg) may select `run_with_dns_tcp`.
The default `run` leaves TCP fallback disabled. For fresh sessions
under the same DNS permission, see the separate [answer lifetime
profile](renewal.md). The [application resolver](dispatch/) checks
the same question on connected UDP and TCP sockets before requesting a
single asset. Use only one resource profile at a time.

## Follow a request

1. [The client](../../cathedral/service/client.omg) asks for
   `omega.invalid` A on IPv4 or AAAA on IPv6. The [provider](../../cathedral/service/question.omg)
   independently checks the exact query and sends UDP from port 41674
   to port 53 on the authorized peer. The [UDP retry rules](../../cathedral/service/#one-dns-exchange)
   still apply. A short packet, wrong ID or different question cannot
   start TCP. A matched TC ends the UDP transaction.
2. [The broker](../../cathedral/service/broker.omg) checks the UDP byte
   totals and revokes its single socket grant **before** requesting
   another. With fallback enabled, [the TCP exchange](../../cathedral/service/dns_stream.omg)
   opens one fresh socket for that owner on the same address pair and
   numeric ports. It writes a [two-byte length](../../../protocols/dns/stream.omg)
   and the exact 31-byte question, including the original ID. Partial
   writes resume at the first unqueued byte.
3. The guest buffers at most 1,202 TCP bytes. It validates one record
   of 12 to 1,200 bytes, requires a direct matching answer with positive
   TTL, requests shutdown and checks both sides of the close. On active
   close it submits the final ACK before retirement. This fixture
   uses that TCP tuple only once. It does not service subsequent FIN
   retransmissions after releasing the socket.
4. The provider checks socket accounting, releases the TCP grant and
   sends one unframed page. The application independently checks the
   answer and compares every address byte against its fixed permission.
   Only then does it launch the other reader and begin HTTP.

This fixture preserves the ID because its single-flight client verifies
the returned page against the original request. It uses predictable
test IDs and ports. The [separate RRset resolver](../../../clients/dns/)
requires fresh IDs and supports aliases and caching. The TCP profile has no
recursive resolution, cache, alias traversal or cryptographic DNS
authentication.

## Stop conditions

- TCP gets at most 4,096 turns and four seconds on the guest clock.
  The original deadline, lease and broker permission can end it earlier.
  A deadline wins ties, even when a complete answer is readable.
- A short record at EOF, an invalid length, extra bytes, wrong ID or
  question, a second TC, an unsupported answer, zero TTL, reset, failed
  submission, loss of permission or incomplete closure stops the attempt.
  An oversized length fails as soon as the two length bytes arrive.
- The guest issues no further DNS query after the TCP attempt. Transport
  retransmission belongs to TCP. On failure the provider retires local
  socket state. If the original channel, time and accounting still
  permit delivery, the client receives the original TC reply and rejects
  it. A refused exchange never supplies a partial answer.
- The provider sends no reset for this DNS refusal. Linux can repeat an
  unacknowledged FIN. [The replay checks](capture.mk) count up to three
  exact repeats of the final segment in the two malformed cases and
  reject changed sequence numbers, checksums or payload.

## Replay and inspect

Run from the Network root with gzip and the Network compiler. Replay
uses local captures and needs no namespace, guest or host resolver.

```bash
make inspect
make -f examples/resources/peer.mk replay-dns
make -f examples/resources/peer.mk view-dns CAPTURE=build/dns-resources-6.pcap
```

The first table shows UDP packet numbers, ports, ID, question type,
TC and raw bytes. The second table uses [TCP reassembly](../../../tools/inspect/guides/dns.md)
to show the first packet and completion packet for each DNS record and
the query referenced by each reply. The ID is insufficient to infer
fallback in a general trace. [Replay](capture.mk) also checks the
address pair, exact question, record order, TCP sequence numbers and
checksums. A packet trace alone cannot establish broker authorization
or successful cleanup.

## Boot the live matrix

Prepare the [guest compiler and kernel](../../cathedral/README.md#build-the-kernel)
and the [private TAP](../../sharing/tap.md). Add socat and GNU coreutils
to the usual dnsmasq, TShark, nginx and QEMU prerequisites. Set
`SOCAT` to its absolute path if it is outside PATH. Start as a regular
user. Use Network's pinned compiler for the first command and the guest
compiler for the TAP commands.

```bash
make -f examples/cathedral/Makefile check GUEST=resources IP_VERSION=6 DNS_TCP=1
make -f examples/cathedral/Makefile tap GUEST=resources IP_VERSION=4 DNS_TCP=1
make -f examples/cathedral/Makefile tap GUEST=resources IP_VERSION=6 DNS_TCP=1
```

Each boot gets its own [network namespace](../../sharing/tap.mk)
with loopback and an isolated TAP. The guest sees only port 53 for DNS.
A [fixture peer](peers.mk) returns TC in one UDP datagram. For complete
TCP replies a local socat relay forwards the same framed query to
dnsmasq on port 1053. The malformed and silent fixtures use dedicated
local TCP peers. The last boot uses ordinary dnsmasq on UDP port 53.

| IPv4 | IPv6 | Expected outcome |
| --- | --- | --- |
| [Resources](resources-4.pcap.gz) | [Resources](resources-6.pcap.gz) | Valid reply and four GETs on two HTTP connections, exit 0 |
| [Alternate](alternate-4.pcap.gz) | [Alternate](alternate-6.pcap.gz) | Valid reply for an unauthorized address, exit 12 |
| [Truncated](truncated-4.pcap.gz) | [Truncated](truncated-6.pcap.gz) | A second TC over TCP, exit 13 |
| [Oversize](oversize-4.pcap.gz) | [Oversize](oversize-6.pcap.gz) | A two-byte prefix declaring 1,201 bytes, exit 13 |
| [Silence](silence-4.pcap.gz) | [Silence](silence-6.pcap.gz) | No reply before the TCP deadline, exit 13 |
| [Encoded](encoded-4.pcap.gz) | [Encoded](encoded-6.pcap.gz) | Normal UDP answer without TC. No TCP DNS. The independent HTTP reader finishes while the manifest reader rejects content coding, exit 26 |

The live checks compare both DNS transactions with TShark and verify
dnsmasq answers, application exit status, socket release and nginx
logs. Refusals after DNS must have no HTTP packets or access log
entries. The [native and Psi tests](../../cathedral/service/tests.omg)
also exercise split lengths and bodies, mismatched IDs, stale timers,
excess bytes and publication before close.

## Recorded evidence

Network `bd7d95c6c784ded49aad0bcd59822155dda813e7`,
Cathedral `cca8bf49a568db15db102940f8e359f5017e2a3a` and
Omega `e1b53fc4de40737f5fd1a0b9bbd7af8f96fcf3e2` produced these
captures. Each family passed 91 native/Psi comparisons before packaging
a 437,616-byte ELF. All twelve boots passed. There were ten TCP DNS
exchanges with one 33-byte question each and two ordinary UDP lookups.
nginx recorded twelve GETs across the four boots that reached HTTP.

| Resource boot | DNS ID | UDP question and TC packets | TCP question and answer packets | Allowed address |
| --- | ---: | --- | --- | --- |
| IPv4 | 469 | 10, 11 | 17, 19 | `10.0.2.2` |
| IPv6 | 124 | 13, 14 | 20, 22 | `2001:db8:1::2` |

Linux repeated one FIN after the IPv4 oversize refusal. Neither silent
resolver sent a response. The guest recorded local release on expiry
in both cases. Development checks also rejected twelve evidence
changes, including a missing TC, swapped outcomes, a false expiry,
an unauthorized address reported as allowed, a mismatched dnsmasq
question type and HTTP activity after refusal.
