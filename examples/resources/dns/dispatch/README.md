# Resolve a name and fetch one authorized resource

[Start in the application](../../lookup.omg). It uses a connected UDP
socket, optionally a DNS TCP stream, then an HTTP session on one
authenticated Cathedral channel. Only the [provider](../../service/dispatch.omg)
can reach the network device. Both tasks check the DNS result before
using HTTP. A useful answer can narrow an existing permission. It
cannot grant access to another host.

To see what bytes can escape a refused request, run the
[three write refusals](refusals.md) against independent Linux readers.

## Follow the three decisions

1. [Launch](../../launch.omg) starts a single provider and keeps the
   control channel in the device-free supervisor. Each flow gets one
   socket slot and two broker grants. Release both grants and verify
   the socket and byte counters before the next OPEN. The caller never
   supplies a peer address, transport, port or account.
2. Both tasks construct the same [question](../../../cathedral/service/destination.omg)
   for `omega.invalid` under a fixed family. The application uses
   [datagram.send](../../../../integrations/cathedral/streams/datagram.omg).
   The provider checks the exact request **before** the socket can
   accept any bytes. It independently keeps the delivered reply using
   [step_checked](../../../../integrations/cathedral/streams/#check-a-request-before-granting-another-service).
   Each side checks the ID, response header, question, class and type.
   A matched TC in UDP allows one TCP retry of those same 31 bytes
   after a [two-byte length](../../../../protocols/dns/stream.omg).
   Only advance by an acknowledged prefix after a short TCP write.
3. [The address decision](../../../cathedral/service/destination.omg)
   requires exactly one matching, direct A or AAAA record with positive
   TTL. No aliases, extra records or address substitutions. Count TTL
   conservatively from before sending the query, then clip permission
   to the earlier task or interface deadline. For a two-second answer
   this fixture deliberately waits 220 ticks on the 100 Hz guest clock.
   Each task rechecks time before continuing. On success the provider
   permits only the [asset GET](../../consumer.omg), including the exact
   path, authority, encoding and close headers. The application checks
   HTTP 200, 1024 copies of `resource`, remote EOF and orderly closure.

The profile binds guest `10.0.2.15` to peer `10.0.2.2` or guest
`2001:db8:1::15` to peer `2001:db8:1::2`. All addresses and
ports belong to a private Linux TAP lab. The only HTTP origin is
`http://omega.invalid:18184`.

| Grant | Local port | Remote port | Allowed request | Reply budget |
| --- | ---: | ---: | ---: | ---: |
| DNS UDP | 41930 | 53 | 31 bytes | One datagram up to 1188 bytes |
| DNS TCP | 41931 | 53 | 33 bytes | One frame up to 1188 bytes including length |
| HTTP TCP | 41932 | 18184 | 96 bytes | 10240 bytes including headers |

## Where the flow stops

Each task has a 3000-tick deadline. The provider checks grant and
address lifetime on every turn, allows 40000 turns per exchange and
parks while idle. It permits one attempt per grant, with a 65536
byte per second IPC budget. A deferred read can wait 100 ms. A short
buffer, unexpected socket outcome, lost IPC reply or failed close
cannot authorize a later flow. There is no replay after an uncertain
send. A response larger than the buffer, an incomplete frame, a
second TC or extra bytes in the delivered frame cannot admit HTTP.

For DNS TCP this example cancels after receiving one complete frame.
It submits one reset while the grant is live and then retires the
socket. Linux socat can report `Connection reset by peer` after the
reply. A FIN can arrive before the reset in the second-TC case.
The HTTP path instead checks EOF and completes both FIN exchanges.

This exercise uses predictable IDs and ports for trace matching.
It has no recursive resolver, answer cache, cryptographic DNS
authentication, TLS or ambient network access. It intentionally
stops on the first wrong DNS answer. The separate [brokered retry](../)
has different loss and close rules.

The [optional Linux gateway](../../gateway/) uses the same approved
request with a separate HTTPS origin. Its trust ends at Linux. The
guest still exchanges cleartext with the gateway.

## Seven independent boots per family

Each row starts in its own user and network namespaces. Linux
dnsmasq, [socat](../peers.mk) and [nginx](../../nginx.conf)
are the only services. The runner verifies isolation on entry
and exit. A refusal counts as a successful check only when both
sides report it, the capture contains no HTTP traffic and the server
access log is empty.

| Mode | Evidence | Expected action |
| --- | --- | --- |
| `direct` | Direct authorized address, TTL 60 | One GET |
| `fallback` | Matched TC, then the same address over TCP | One GET |
| `alternate` | Matched TC, then `10.0.2.9` or `2001:db8:1::9` | Stop before the HTTP grant |
| `alias` | CNAME to `target.invalid` and an approved address | Do not chase the name |
| `expire` | Correct address with TTL 2 | Wait for expiry, then refuse |
| `wrongid` | TC with identifier 1 instead of 14615 | No TCP retry |
| `truncated` | A second TC in the framed reply | No further attempt |

## Run and replay

Use the [guest prerequisites](../../../cathedral/README.md#build-the-kernel)
and [isolated TAP guide](../../../sharing/tap.md). Install socat,
dnsmasq, nginx, QEMU and TShark for live runs. Select one resource
profile per build. The optional `REFUSALS=1` check requires `SERVICE=1`. Use the repository compiler for staging and replay,
then the guest compiler for both TAP commands.

```bash
make -f examples/cathedral/Makefile check GUEST=resources SERVICE=1 IP_VERSION=6
make inspect
make -f examples/resources/dns/service.mk replay
build/inspect/inspect build/dispatch-fallback-6.pcap --dns --fallback
read -r query reply syn answer reset http <build/dispatch-fallback-6.frames
build/inspect/inspect build/dispatch-fallback-6.pcap --follow "$http" --full --http

make -f examples/cathedral/Makefile tap GUEST=resources SERVICE=1 IP_VERSION=4
make -f examples/cathedral/Makefile tap GUEST=resources SERVICE=1 IP_VERSION=6
```

[Replay](../service.mk) uses the [packet checker](../service.awk) to
compare complete DNS bytes, endpoint tuples, checksums and TCP order.
It compares the fallback analysis and extracts the request and body
from the HTTP stream. Live checks also compare the packet fields
and payloads against TShark, the nginx log, guest markers and exit
status. Each work directory contains `build/network-guest/MODE.log`,
`MODE.pcap`, `MODE/access.log` and `MODE/dispatch.*`.

## Recorded runs

Network `6fb5d35b3b3ec7760357f3590e9811ce3014df76` with Cathedral
`cca8bf49a568db15db102940f8e359f5017e2a3a` and guest Omega
`e1b53fc4de40737f5fd1a0b9bbd7af8f96fcf3e2` produced a 400752-byte ELF
for each family. Both builds passed 105 native and Psi comparisons.
Each of the fourteen boots returned zero. Only four transferred an
HTTP object, 8192 bytes each. The Linux socket checks ran in separate
namespaces under QEMU 10.0.13 on Linux 6.18.64 with TShark 4.4.19.

Read each row from the UDP question and reply through any DNS TCP
SYN, completed DNS answer, guest reset and HTTP SYN. Missing stages
are omitted here and appear as zeroes in the six-column `.frames`
files. Packet numbers can change on new runs.

| Mode | IPv4 packets | IPv6 packets |
| --- | --- | --- |
| `direct` | [12, 13, 16](direct-4.pcap.gz) | [13, 14, 17](direct-6.pcap.gz) |
| `fallback` | [12, 13, 16, 20, 22, 25](fallback-4.pcap.gz) | [13, 14, 17, 22, 24, 27](fallback-6.pcap.gz) |
| `alternate` | [12, 13, 16, 21, 24](alternate-4.pcap.gz) | [16, 17, 20, 24, 26](alternate-6.pcap.gz) |
| `alias` | [12, 13](alias-4.pcap.gz) | [16, 17](alias-6.pcap.gz) |
| `expire` | [12, 13](expire-4.pcap.gz) | [14, 15](expire-6.pcap.gz) |
| `wrongid` | [11, 12](wrongid-4.pcap.gz) | [16, 17](wrongid-6.pcap.gz) |
| `truncated` | [11, 12, 15, 21, 24](truncated-4.pcap.gz) | [14, 15, 18, 23, 26](truncated-6.pcap.gz) |

In a second [IPv6 truncated reply](repeated-6.pcap.gz) from Network
`4a5ca17e9352f5378f601b44c061123efc187311` on the same Cathedral and
Omega versions, Linux repeated the 27 final payload bytes with FIN
before receiving the guest ACK. Packet 24 completed the DNS response.
Packet 25 repeated the same bytes, flags, sequence and acknowledgment.
The guest reset DNS at packet 29 and opened no HTTP connection.
Replay preserves the first completion packet and checks that changing
any of those four fields fails. This special case covers the repeated
final DNS segment. General retransmission analysis belongs to the
[inspector](../../../../tools/inspect/guides/dns.md).
