# Locally validated DNS answers

Use [resolve.resolve](resolve.omg) when the application requires DNSSEC
for an A or AAAA question. The Linux x86-64 adapter delegates DNSSEC and
the upstream TLS connection to libunbound. Each call starts with a new
context and one explicitly granted numeric DoT forwarder. The result
requires local validation against a caller-provided DNS trust anchor.
An upstream AD flag alone cannot authorize data.

For an end-to-end HTTPS request over a validated address, see
[the optional HTTPS adapter](../validated_https/).

## Cancellable address sets

Configure private `Settings` with a numeric resolver endpoint, DNS
identity, CA and DNS trust anchor. Call `watch` with those settings, an
independent resolver identity grant, the canonical question name, two
booleans selecting A and AAAA respectively, a timeout in milliseconds
and application state. [The browser owner](../validated_navigation/)
selects families solely from authorized numeric endpoints.

[Query ownership](queries.omg) covers asynchronous submission,
polling and teardown. One private context submits both permitted
families before waiting. A bogus, insecure or failed result in either
family suppresses the entire address set. Inconsistent NXDOMAIN and
positive results also fail. Each question owns a separate callback
queue. On cancellation, the adapter cancels pending work, disposes
the context and drains both queues before returning.

A synchronous worker runs `Controller.active` before submission, at
each polling turn and after completion. Return false to cancel. Poll
waits are capped at 20 ms. Callbacks, local file loading, provider
execution and cleanup can add latency. The optional callback can read
local input and call trusted foreign code. It receives no native handle.
Use `resolve` for ordinary single-family calls without input authority.

## Application contract

See the [example](../../tests/dnssec/main.omg) and its [build grants](../../tests/dnssec/build.omg).
Call `resolve(grant, endpoint, identity, ca, anchor, name, kind, timeout_ms)`.

- Grant disclosure of this question, aliases and supporting validation
  queries to one authenticated resolver. Pass its lowercase ASCII DNS
  identity independently in `grant` and `identity`. The bytes must match.
- Supply a trusted [Candidate](../../clients/racing/) with the resolver's
  exact IPv4 or IPv6 address, port and nonzero grant key. Only unscoped
  addresses are accepted. Maintain those grants through the call.
- Supply absolute, NUL-free paths shorter than 4096 bytes. The TLS CA
  bundle is a replacement PEM file. The separate static anchor file
  contains trusted DNSKEY or DS records in libunbound's text format.
  Keep files, provider configuration, time and native dependencies trusted.
  The caller owns anchor provenance, applicability and timely rollover.
  No root key download, trust-on-first-use or persistent state is involved.
- Use a lowercase ASCII hostname without the final dot, type A or AAAA
  and a deadline budget of 1–300000 milliseconds. Convert international
  names with [hosted IDNA](../idna/) before granting a lookup.

Check `outcome == SECURE` first. Only then examine `status`. OK includes
one to eight network-order addresses with a provider TTL in seconds.
NXDOMAIN and NO_DATA are validated negative results. Every other outcome
clears all addresses, count, TTL and status. Address results never confer
permission to connect.

| Outcome | Meaning |
| --- | --- |
| REFUSED | Local input or grant checks failed |
| SETUP | Context, TLS settings or trust configuration failed |
| FAILED | Provider, transport or DNS failure, including no usable response |
| TIMEOUT | Budget expired, including while awaiting the worker |
| BOGUS | Validation rejected the response |
| INSECURE | No locally secure answer, including unsigned data |
| LIMIT | More addresses than the bounded result can hold |

## Provider and lifecycle

[policy.omg](policy.omg) constructs the forwarder string from checked
numeric fields and a canonical name. There is no resolv.conf, hosts-file,
search-domain or caller-supplied configuration import. Root forwarding
uses a single address with TLS, hostname verification, SNI and the
explicit CA bundle. UDP, system roots and trust-anchor signaling are
disabled. The provider can retry on the same endpoint. It has its own
TLS negotiation and certificate-name rules. Applications requiring
the explicit `dot` ALPN check can use [the separate DoT transport](../dot/),
which has no local DNSSEC validation.

The private asynchronous worker signals a pollable descriptor. The
calling thread dispatches its one completion through a native queue,
copies bounded fields from the libunbound.so.8 result and releases it.
Cancellation on timeout or poll failure precedes teardown. Context
destruction stops the worker. The deadline cannot interrupt a blocked
provider call, file read or thread teardown. Keep diagnostics private
as the native provider can emit error details on standard error.

[provider.omg](provider.omg) contains the private callback and native
contracts. [result.omg](result.omg) owns the little-endian x86-64
`struct ub_result` layout. Use Debian 13's threaded libunbound8 with
OpenSSL support and GLib 2. Review the ABI, trust handling and peer
tests before changing providers or platforms.

## Independent test

Run `make -f tests/dnssec/Makefile` with libunbound8, ldnsutils,
Unbound, GLib, OpenSSL 3 and both loopback families. Reserve TCP ports
30765 and 30766. Add `trace` with strace to check resolver destinations,
absence of datagram sends and descriptor closure.

ldns generates a temporary signing key, signs the local zone and verifies
it. The fixture changes one A record after signing and checks that ldns
now rejects the zone. A separate Unbound process serves the data over
TLS without validating it. The client verifies A, AAAA, CNAME, NXDOMAIN
and NO_DATA. It withholds bogus, unsigned and oversized answers.
The [complete peer log expectation](../../tests/dnssec/questions.txt)
includes same-peer DNSKEY lookups and validation retries. Wrong CA and
wrong identity never deliver a DNS question. An authenticated OpenSSL
peer that withholds its response exercises the cancellation path.
