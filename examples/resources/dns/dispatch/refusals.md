# What can reach a peer after a refused request

[This guest](../../refusal.omg) has a real channel. It tries an
unapproved DNS question, a different HTTP path and a changed suffix
after a short write. [The provider](../../service/dispatch.omg) checks
each entire write **before** offering it to the socket. It rejects a
subsequent correct request on the same flow too. Only the prefix of a
previously approved write can reach Linux.

## One channel, four separate permits

| Guest port | Application operation | Data delivered |
| --- | --- | --- |
| 41933 UDP | Ask for `xmega.invalid`, then retry with the approved name | No datagram |
| 41930 UDP | Start an independent lookup for `omega.invalid` | One 31-byte query to dnsmasq |
| 41934 TCP | Offer `GET /other` and then the correct 96-byte request | Handshake and reset, zero application bytes |
| 41935 TCP | Offer the complete approved GET with five bytes of send credit. After the short write, offer a changed suffix then the original suffix. | Handshake, exactly `GET /`, Linux ACK of those five bytes, then reset |

The three rejected exchanges each return two `Denied` replies with
count zero. A valid policy violation consumes a command number.
[The channel](../../../../integrations/cathedral/streams/provider.omg)
keeps the denial in the endpoint until CLOSE. Malformed or stale
commands still fail without a reply. Cancellation cannot retract bytes
that a previous write placed in the stack. A refusal cannot be used
to authorize another service.

Every permit is fixed by the test provider before the caller can use
it. Releasing a denied DNS grant cannot start HTTP. A new grant,
a new direct answer and a fresh address check precede the HTTP probes.
The two TCP grants have separate ports and each expires with the
answer. No wire field lets an application select the next grant.

The short write accepts five of 96 bytes. The caller waits 50 ticks
on the 100 Hz clock and checks writability. Its next offer starts
with `assXt` where the remaining request begins with `asset`. Even
the three matching bytes of that rejected offer must stay local.
Applications needing an all-or-nothing operation should transfer
one complete request to a provider that validates it in full before
starting the send.

## Replay or boot

Follow [the service setup](README.md#run-and-replay) with socat and
`ss` available. The runner binds two bounded readers to one Linux
TCP listener in a fresh network namespace. It selects the destination
file from the two allowed source ports. A reset can produce an
expected `Connection reset by peer` in socat. Every guest, capture and
log is local to the lab.

```bash
make inspect
make -f examples/resources/dns/service.mk replay-probes
make -f examples/cathedral/Makefile check GUEST=resources SERVICE=1 REFUSALS=1 IP_VERSION=4
make -f examples/cathedral/Makefile tap GUEST=resources SERVICE=1 REFUSALS=1 IP_VERSION=4
make -f examples/cathedral/Makefile tap GUEST=resources SERVICE=1 REFUSALS=1 IP_VERSION=6
```

[The checker](../service.awk) verifies the fresh DNS traffic,
packet direction, checksums, initial sequence numbers, payload, ACK
and reset order. Live checks compare each TCP and UDP packet with
TShark. They check only one query reached dnsmasq and compare the
Linux application reads in `probes/41934.bytes` and `probes/41935.bytes`
against the expected zero and five bytes. Both connections must
disappear from `ss` before the listener stops.

## Recorded runs

The clean builds at Network `ef5f62c94538809ac6b3141b4262097418387012`
passed 106 native and Psi comparisons each. Both guests returned zero.
To eliminate unused branches, Network
`ff0176e9bfd0f157a4af23f4fbe371c23850ba2a` selects the test entry
when staging. The recorded runs below use fresh, separately built
359792-byte ELFs at that revision, the same Cathedral
`cca8bf49a568db15db102940f8e359f5017e2a3a` kernel and packaging tools
and Omega `e1b53fc4de40737f5fd1a0b9bbd7af8f96fcf3e2`. Both returned
zero with no remaining Linux connection. The five payload octets
were `47 45 54 20 2f` in both runs.

| Observation | [IPv4 packet](probes-4.pcap.gz) | [IPv6 packet](probes-6.pcap.gz) |
| --- | ---: | ---: |
| Independent direct query and answer | 11, 12 | 13, 14 |
| Wrong path, SYN and reset | 15, 18 | 17, 20 |
| Short write, SYN | 21 | 23 |
| Approved prefix | 24 | 26 |
| Linux ACK | 25 | 27 |
| Final reset | 26 | 28 |

The absence of a UDP packet cannot show that an application tried
to send. The denied writes are visible in both the caller and the
provider counters. The packet traces confirm what crossed the TAP.
