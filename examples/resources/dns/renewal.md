# Reuse a DNS answer under one guest grant

The [resource application](../renewal.omg) resolves `omega.invalid`
three times on one authenticated channel. The [provider](../service/provider.omg)
can answer locally while its original DNS parent grant and the answer’s
TTL both remain valid. With a new grant it must send a fresh query,
even if the old answer would have lasted another minute.

## Where the checks live

1. The trusted provider selects `run_with_renewals`. The
   [broker](../../cathedral/service/broker.omg) retains a parent grant
   for a single direct answer in this session. Every lookup opens a new
   flow with a new child grant. Every flow closes and its child grant
   is revoked, including a cache hit.
2. The [entry](../../cathedral/service/resolution.omg) accepts only a
   completed, in-budget DNS transaction with one direct positive A or
   AAAA answer. The HTTP peer in this fixture must be the resolver
   itself. The provider checks the interface, local IP, peer IP,
   parent identity and rights. The application also checks the address
   delivered on its channel.
3. The guest clock measures TTL in milliseconds from receipt. Reuse
   validates the new question and returns a newly serialized answer
   carrying the caller’s ID and the remaining whole seconds. Less than
   a second left is a miss. A clock regression cannot authorize a hit.
   A failed refresh clears the previous answer.
4. The first assignment opens a pair of HTTP connections. The asset
   on port 41910 and the three requests on 41911 finish under their
   separate stream permits. DNS expiry affects future opens. Once both
   sockets have retired, the application asks to resolve again and
   fetches the stylesheet on 41912. The provider then revokes the
   parent, clears the entry and issues a new parent before the last
   lookup for the badge on 41913. A refused destination gets no stream
   grant. At shutdown the provider also retires the last parent.

This is a single, fixed-origin UDP profile. The default guest retains
no answers. Select this option separately from [TCP fallback](README.md).
It has no shared cache, negative caching, alias traversal or DNSSEC.
The isolated network and fixed test ports are suitable for synthetic
data only. For a standalone resolver see [clients/dns](../../../clients/dns/).

## Check the packets

Replay from the Network root with gzip and the Network compiler.
The [checks](renewal.mk) match the question name and type, ID, TTL,
address, order, checksums, TCP opens and closes, HTTP requests and
returned bodies. Packet numbers can show whether a lookup went out on
the wire. Only the live guest logs show grant replacement and the
clock used by the provider.

```bash
make inspect
make -f examples/resources/peer.mk replay-renewal
make -f examples/resources/peer.mk view-dns CAPTURE=build/dns-expire-6.pcap
```

| IPv4 | IPv6 | UDP queries | GETs | Exit | Why |
| --- | --- | ---: | ---: | ---: | --- |
| [Retain](retain-4.pcap.gz) | [Retain](retain-6.pcap.gz) | 2 | 6 | 0 | Reuse a 60-second answer on the second lookup. Refresh under the new parent. |
| [Expire](expire-4.pcap.gz) | [Expire](expire-6.pcap.gz) | 3 | 6 | 0 | A two-second TTL expires while the asset is in flight. Both later lookups go to dnsmasq. |
| [Replace](replace-4.pcap.gz) | [Replace](replace-6.pcap.gz) | 2 | 5 | 12 | Reuse the first answer. After parent replacement the new reply names an unauthorized peer. No SYN from 41913. |
| [Alias](alias-4.pcap.gz) | [Alias](alias-6.pcap.gz) | 1 | 0 | 13 | A CNAME to `target.invalid` plus the allowed address fails the direct-answer check. No reader or HTTP connection starts. |

## Reproduce with Linux peers

Follow [guest setup](../../cathedral/README.md#build-the-kernel) and
the [private TAP prerequisites](../../sharing/tap.md). Run the check
with Network’s compiler and both TAP commands with the guest compiler.

```bash
make -f examples/cathedral/Makefile check GUEST=resources IP_VERSION=6 DNS_TTL=1
make -f examples/cathedral/Makefile tap GUEST=resources IP_VERSION=4 DNS_TTL=1
make -f examples/cathedral/Makefile tap GUEST=resources IP_VERSION=6 DNS_TTL=1
```

Each [boot](../../sharing/tap.mk) runs in a fresh unprivileged user and
network namespace with only loopback and an isolated TAP. For the
replacement case the harness waits for nginx to record a request,
updates dnsmasq’s hosts file and sends SIGHUP. The allowed address
changes in the DNS reply from `10.0.2.2` to `10.0.2.9` or from
`2001:db8:1::2` to `2001:db8:1::9`. The permission still covers only
the original address. Verify results against TShark, nginx access logs,
dnsmasq and the guest serial log. [Native and Psi tests](../../cathedral/service/tests.omg)
also exercise subsecond rounding, changed addresses, clock regression,
stale grants, copied entries and failed refreshes.

## Recorded outcomes

The [Network build](https://github.com/CathedralOS/Network/tree/a2c93d4c06289de4aa2f20e81c742aa06bcc0c7b)
used Cathedral `cca8bf49a568db15db102940f8e359f5017e2a3a` and Omega
`e1b53fc4de40737f5fd1a0b9bbd7af8f96fcf3e2`. Each family passed 93
native and Psi comparisons and produced a 454,000-byte ELF. The eight
boots recorded 16 DNS queries and 34 GETs. Six boots reached the
second lookup. Their guest clock readings are in milliseconds below.

| IP | Boot | First receipt / expiry | Second lookup complete | Second receipt / expiry | Receipt under new parent |
| --- | --- | ---: | ---: | ---: | ---: |
| IPv4 | Retain | 4680 / 64680 | 7860 | 4680 / 64680 | 7960 |
| IPv6 | Retain | 1420 / 61420 | 4570 | 1420 / 61420 | 5030 |
| IPv4 | Expire | 4630 / 6630 | 8300 | 8290 / 10290 | 8670 |
| IPv6 | Expire | 1490 / 3490 | 5450 | 5440 / 7440 | 5610 |
| IPv4 | Replace | 4630 / 64630 | 8190 | 4630 / 64630 | Refused |
| IPv6 | Replace | 1320 / 61320 | 4770 | 1320 / 61320 | Refused |

Each `Network DNS lifetime` line records the old receipt and expiry,
the retained or refreshed receipt and expiry, the current instant and
a flag indicating replacement of the parent. Refusal clears both new
times to zero. In the IPv6 expiry capture, replies 13, 102 and 125
precede the initial pair of connections, the stylesheet SYN at 105
and the badge SYN at 128 respectively. The replacement capture has
only two replies, 16 and 123. The SYN at 103 uses the retained answer
and there is no further SYN after reply 123.
