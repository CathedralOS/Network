# DNS over QUIC

Start at [resolve.omg](resolve.omg) for A or AAAA over a single authenticated
QUIC v1 connection on Linux x86-64. [The example](../../tests/doq/main.omg)
shows both address families and the [build plan](../../tests/doq/build.omg)
lists the required grants. Use the same [quiche build](../http3/) as
HTTP/3. This profile negotiates only `doq`.

## Resolve a name

Call `resolve(grant, source, endpoint, server, ca, name, kind, timeout_ms)`.

- Authorize disclosure of the question and its aliases to one resolver.
  Supply its independent name grant and the identical ASCII DNS name in
  `server` for SNI and certificate verification.
- Supply the approved numeric source address (4 or 16 octets) and a
  same-family [Candidate](../../clients/racing/race.omg) with zero scope,
  nonzero grant and UDP port, normally 853. No bootstrap lookup occurs.
- Pass an absolute path to a trusted PEM file, the question name,
  `A` or `AAAA`, and a 1–300000 ms budget. All questions share one
  monotonic deadline. A synchronous provider call can overrun it.

The PEM file **extends** the roots loaded by quiche. This arrangement
cannot restrict trust to that file alone. The [HTTP/3 example](../../tests/doq/site.omg)
uses a separate CA file for the site and checks failure with the resolver
file when the site uses a private root.

Read `answer` only on `outcome == OK`. Check its
[status](../../protocols/dns/wire.omg) for `OK`, `NO_DATA` or `NXDOMAIN`.
Each address still needs separate application approval before contact.
The result fields have stable numeric identifiers for external adapters.
`attempts` counts prepared questions. A handshake failure leaves it zero.

For reuse, pass a caller-owned [Session and Scope](../../clients/dns/#authenticated-resolver-cache)
before the same parameters to `resolve_cached`. Check current authority
before each call. Use a separate partition for each trust domain. Advance
the policy epoch on any grant, interface or trust change, including
replacement of a file under the same path. Revocation erases answers and
rejects stale epochs. A cache hit uses no socket and has zero attempts.

## Follow a query

1. The [client](../../clients/dns/resolver.omg) prepares a question.
   It assigns a fresh local ID on each alias follow-up.
2. The [QUIC adapter](../http3/dns.omg) authenticates before invoking
   the first preparation callback. It uses a new client bidirectional
   stream for each question, with a zero ID and FIN on the request.
3. The [wire profile](../../protocols/dns/doq.omg) waits for exactly one
   length-prefixed reply and FIN. A nonzero ID, TC, trailing message or
   incomplete frame fails the exchange. Only then does the adapter return
   the payload for local ID restoration and question matching.

The profile supports up to eight alias hops and 65535 reply octets per
stream. It runs questions sequentially and closes the connection at the end
of the lookup. No early data, plaintext fallback, zone transfer or DNSSEC
validation is performed. Use [DNSSEC](../dnssec/) for local validation.

## Confirm a browser destination

[discover.confirm](discover.omg) accepts the resolver grant, source, numeric
endpoint, server name and trust path, followed by the authorized site name,
its independently granted candidate and the budget in milliseconds. It
requires an HTTPS service record offering `h3` on that same host and port.
For a non-default origin port use a named target as described by the
[client selector](../../clients/dns/service.omg). On a match it asks for
A or AAAA on the next stream and checks the exact address. Hints never
substitute for an address answer. Missing or incompatible offers stop
before the address query. Only `OK` confirms the route. The returned
`ttl` is the shorter remaining lifetime rounded down to whole seconds.
A result with less than one second left is refused.

## Verify

Run `make -f tests/doq/Makefile trace` in an isolated dual-stack loopback
namespace with quiche 0.30.2, Knot 3.4.6, kdig, OpenSSL, ngtcp2's
`gtlsserver` and strace. CI runs the peer test without strace. Knot serves
two local zones. A cross-zone CNAME requires two streams on one socket.
The HTTP/3 peer rejects the ALPN offer. The test also changes the
certificate name and root, leaves a port silent, exercises positive and
negative cache hits and revokes a grant. The trace checks all 26 sockets
close and confines datagrams to the four approved loopback ports.
