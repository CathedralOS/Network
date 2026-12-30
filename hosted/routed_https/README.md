# HTTPS GET on a selected socket

This Linux x86-64 adapter connects the [DoH](../doh/) or [DoT](../dot/) resolver,
[dual-stack TCP dialer](../racing/), OpenSSL 3 and the [HTTP/1.1
parser](../../protocols/http/) or [HTTP/2 client](../../clients/http/http2/). Use it for a single request when policy
also restricts the actual addresses the service may contact.

Start at [fetch.omg](fetch.omg) for the public grant checks and dialer.
[tls.omg](tls.omg) drives the winning connection through private
[TLS over a connected flow](../tls_flow/). [message.omg](message.omg) prepares
the request and parses authenticated prefixes. [delivery.omg](delivery.omg)
publishes headers and body slices. [model.omg](model.omg)
defines results, options and the shared clock.

## Authenticated HTTPS proxy

Use [proxy.stream](proxy.omg) for one HTTP/2 GET through a TLS-protected
HTTP/1.1 CONNECT proxy. See the [typed caller](../../tests/proxy/secure/main.omg)
and [build grants](../../tests/proxy/secure/build.omg).

1. Authorize one canonical HTTPS proxy origin, its matching requested
   origin, trust file and one numeric endpoint grant on the same port.
   Give the proxy permission to learn the target authority, resolve it
   and connect. Enforce any target address restrictions at that boundary.
2. Supply a dedicated Basic username and password as separate slices of
   1–256 printable ASCII bytes each. A username cannot contain a colon.
   The client sends this credential once, after the proxy certificate,
   name and ALPN pass. Keep credentials out of URLs, logs and arguments.
   Protect process memory. The client does not guarantee zeroization.
3. Supply an independent HTTPS origin grant, full URL and trust file.
   Each TLS layer uses its own DNS name and trust settings. An empty
   file argument selects system roots. Both require TLS 1.3.
4. Supply a [window](selection.omg), body limit up to 16 MiB, and the
   same [consumer](delivery.omg) used for direct requests. One deadline
   covers dial, both handshakes, CONNECT, and delivery. Returning false
   cancels the stream. Discard any partial result on failure.

`proxy_status` describes CONNECT and `response.status` describes the
origin. Zero means no status was recorded. `response.selected` identifies
the proxy socket. A 401 or 407 ends the attempt. There is no credential
discovery, challenge retry, origin cookie, redirect, direct fallback or
local target lookup. These grants apply only to this call.

Run `make -f tests/proxy/secure/Makefile trace` on isolated dual-stack
loopback with OpenSSL 3, nginx with the stream module, tinyproxy and
strace. The test uses ports 30670–30674. Override `STREAM_MODULE` for
a non-Debian installation. nginx terminates the proxy TLS layer and
forwards CONNECT to tinyproxy on private loopback. The separately
certified origin checks HTTP/2, SNI and the absence of both authorization
fields. The fixture credentials are public test values.

## Authorization

See [the application](../../tests/routed_https/main.omg) and
[its build grants](../../tests/routed_https/build.omg). Supply the following
arguments to `fetch.get` in order.

1. An independently granted canonical HTTPS origin, an ASCII HTTPS URL
   with a DNS host, and the origin CA file.
2. The independent resolver origin grant, the configured numeric HTTPS
   resolver origin, and its CA file. This grants disclosure of the named
   host and its aliases to the resolver at `/dns-query`.
3. One to sixteen [permitted socket endpoints](../../clients/racing/),
   Options and a mutable body buffer.

Each endpoint must carry a nonzero caller-issued grant and match the
target port. Never derive this list from a DNS answer alone. The trusted
caller authorizes the exact addresses, scopes, port and lifetime before
the call. Keep grants valid through the blocking operation. The two CA
arguments are independent. Empty selects the provider's system roots.
An absolute path selects the caller's replacement PEM trust bundle.
Protect host trust files, environment and provider configuration.

Options choose a preferred family (4 or 6), a 10–2000 ms delay between
connection attempts and a shared monotonic deadline of 1–300000 ms.
The budget includes resolution, racing, handshake and response. It cannot
preempt native setup or blocked provider code. There is no asynchronous
revocation callback. An external supervisor is needed for a hard deadline.

## Use authorized endpoints directly

For an independently supplied address list use [direct.get](direct.omg)
or `direct.stream::<State, Sink>`. Supply the origin grant, original
HTTPS URL, origin CA, endpoint grants and a [selection.window](selection.omg)
created from the usual Options. For GET finish with a mutable output
buffer. For streaming finish with a body limit and mutable state.

A window holds a monotonic absolute deadline. Create one before beginning
the operation, including any external resolution. The direct entry
rechecks every granted endpoint and requires the original URL port.
It contacts only those endpoints without making any DNS queries. Host,
SNI and certificate verification still use the URL domain. The [example](../../tests/routed_https/direct.omg)
covers a matching origin, port mismatch, wrong certificate and invalid grant.
Redirections and new requests require fresh authorization.

## Select an encrypted resolver

The original `get` and `stream` entries continue to use DoH without
answer reuse. To choose the resolver and answer policy, call
`get_with_dns` or `stream_with_dns` with a mutable [DNS session](../../clients/dns/#authenticated-resolver-cache)
and a [resolution.Plan](resolution.omg) before the ordinary arguments.
Declare the pure DNS client as a direct build dependency. See
[the policy example](../../tests/routed_https/policy.omg).

| Plan | Resolver grant and requested identity | Behavior |
| --- | --- | --- |
| DoH | Canonical numeric HTTPS origin | Fresh POST with no-store |
| DoT | Canonical DNS authentication name | Fresh authenticated connection to the plan's numeric endpoint |
| ServiceDoH | Same as DoH | Require a permitted HTTPS binding or explicit NO_DATA policy |
| ServiceDoT | Same as DoT | Apply the same service checks over DoT |
| ReuseDoH | Same as DoH | Reuse scoped answers or validate new HTTP exchanges |
| ReuseDoT | Same as DoT | Reuse scoped answers or open a fresh authenticated connection |

For every plan the resolver grant is independent of the requested identity
and must match exactly. DoT additionally requires the explicit resolver
[endpoint grant](../dot/). The origin's endpoint grants cannot authorize a
resolver. No plan falls back to another transport.

The two reuse plans require a Scope with a partition and a policy epoch.
Keep the session private. Rotate epochs on policy, partition, peer, grant
or trust changes, including trust changes at a stable path. Revoke retired
epochs with `session.revoke`. Fresh plans do not consult or update
the session and always require current authorization.

Only DNS answers are reusable. Before every contact, even on a hit,
the service validates the current origin and intersects the returned
addresses with the **current** origin endpoints. It then establishes
a new connection and verifies the origin certificate. `queries` reports
attempted resolver exchanges and `cache_hits` counts address types
satisfied from the DNS session.

## Discover a service

The opt-in ServiceDoH and ServiceDoT plans use fresh exchanges for both
the HTTPS record and target addresses. They add a question for the
original service to the resolver's disclosure grant. For example, for
`https://app.fixture.test:30701/service` a trusted caller can authorize
the following alternative with a separate grant for 127.0.0.2 port 30708.

```omega
let offer: |resolution|::Service = |resolution|::authorize("edge.fixture.test", 30708, false);
let plan: |resolution|::Plan = |resolution|::Plan::ServiceDoH { service: offer };
```

Use the same resolver arguments as DoH. For ServiceDoT, also supply the
DoT resolver endpoint inside the plan and use the DoT identity arguments.
The [working example](../../tests/routed_https/discovery.omg) checks both.

The service queries `_30701._https.app.fixture.test` and requires a
compatible binding for exactly the granted name, port and selected ALPN
(`http/1.1` here).
It resolves the chosen target through the same resolver and intersects
the result with the caller's numeric endpoint grants. Address hints have
no effect. SNI, the certificate check, Host and request target continue
to use the original URL. An alternative origin grant does not authorize
a cross-origin redirect.

The final argument to `authorize` permits a narrow direct fallback.
Leave it false to require a usable service record. Setting it true
requires granting the **original hostname and port** and permits direct
address resolution only after an authenticated NO_DATA response with
a covering SOA. This trusts the resolver, with no DNSSEC validation.
Failures, NXDOMAIN, unproved absence, incompatible records, AliasMode,
ECH bindings, unknown mandatory keys and an empty address intersection
never trigger direct fallback. No plan changes resolver or retries a
failed connection against the original service.

`queries` includes service discovery. For a received DNS response,
`service_status` carries the [catalog status](../../protocols/dns/).
A nonzero `service_priority` identifies a selected ServiceMode priority.
`direct_fallback` records use of the authorized NO_DATA path.
`NO_SERVICE` means the answer supplied no permitted route to resolve.

## Connection lifecycle

The service queries the permitted families sequentially with the preferred
family first. It intersects returned addresses with the exact grants,
preserving caller order within a family. A DNS failure aborts the lookup.
NO_DATA permits the other family. NXDOMAIN stops the request. Neither
aliases nor returned addresses can authorize another peer.

The dialer starts at most two attempts concurrently. It closes losing
sockets before returning the winning nonblocking ConnectedFlow. The
adapter alone owns the winner and closes it on every terminal path.
Omega passes ciphertext to and from this flow using two private OpenSSL
memory BIOs. No descriptor escapes to a foreign provider. There is no
second connection, host name lookup of the target, automatic redirect,
proxy, TLS retry on another address or plaintext fallback.

The origin uses a fresh TLS context, a minimum of TLS 1.2, certificate
chain verification and DNS subject alternative name verification with
partial-label wildcards disabled. SNI, certificate identity and Host
come from the original URL, including when DNS returns a CNAME. The default
requires negotiated `http/1.1`. No early application data is
sent. Revocation, CT and browser origin policy remain outside this adapter.

## Stream a group

[group.stream](group.omg) accepts one canonical HTTPS origin grant,
a trust file, numeric endpoint grants, a [window](selection.omg),
a slice of one to eight resources and mutable consumer state. Create
each resource with `group.resource(url, limit)`. All addresses must
belong to the granted origin. The sum of the body limits cannot exceed
16 MiB. The adapter checks the whole list before dialing.

The [multiplexer](multiplex.omg) runs anonymous GETs on the same verified
TLS 1.3 connection with ALPN `h2`. It respects peer concurrency even when
the server permits just one stream. Each call to `Consumer.receive` gives
the original zero-based request index, status and preceding byte count,
validated headers, and either an empty head notification or new bytes.
Rows can alternate or finish out of order. Returning false cancels the
group. The result records each row separately. `submitted` counts requests
prepared for writing, without implying delivery. `completed` counts
responses that reached their wire end. Only commit on group success after
checking individual HTTP statuses. No cookies, retries, redirects, DNS
or socket reuse across calls.

Run `make -f tests/routed_https/group/Makefile trace` for the
[example](../../tests/routed_https/group/main.omg). With IPv4 nginx on
30711, two streams overlap. With IPv6 nghttpd on 30712, eight requests
take turns. The test checks all body lengths and end markers, both
connection logs, five TCP connects and matching closes, a refused
eighth item, aggregate and per-item limits, cancellation and partial
delivery on timeout.

## Results and limits

With `get`, only OK publishes `length` bytes in the caller's buffer. Check HTTP
`status` separately, including for redirects. The result also reports
DNS exchanges, permitted candidates, launched TCP attempts, the selected
grant and TLS version. An endpoint selected at TCP time remains diagnostic
if TLS or HTTP subsequently fails.

The HTTP/1.1 profile requests identity coding, accepts fixed-length
and chunked bodies and requires authenticated TLS shutdown for an
EOF-delimited response. It rejects informational responses, protocol
upgrades and Content-Encoding. A complete framed response triggers local
TLS shutdown without waiting for the peer's reciprocal close. The service
retains at most 80 KiB of HTTP input, returns up to 64 KiB of body and
limits TLS wire traffic to 512 KiB per direction. Host libraries have
their own internal allocation limits. Partial writes preserve their
remaining ciphertext. WouldBlock uses Omega readiness polling.

## Require HTTP/2

Use `fetch.exchange::<State, Sink>` with `fetch.Protocol::Http2` before
the usual `stream_exchange` arguments. For numeric grants use
`direct.stream_for::<State, Sink>` with the same protocol before the
`direct.stream` arguments. The existing entries use `Http11`.
[The HTTP/2 adapter](http2.omg) requires TLS 1.3 and exact ALPN `h2`.
Service binding plans require the same ALPN. There is no downgrade.
The URL supplies :authority and :path even on an alternative port.

The [pure GET client](../../clients/http/http2/) handles framing, HPACK,
window updates and informational responses. Use the same delivery contract
below with a 0–16 MiB body limit. A body callback receives 1–16384 bytes.
The TLS channel allows up to 32 MiB of ciphertext per direction. The
request ends on the first stream. No connection pooling, server push,
response coding or trailers. Cookie values must also avoid outer spaces.

## Browser requests

Use the optional [routed browser adapter](../routed_browser/) to share
HSTS, credential selection and text URL processing with pooled sessions.

For a trusted transport integration, `stream_exchange` accepts the same
arguments as `stream_with_dns` with a selected Cookie field value before
`max_body`. Empty omits the field. Only the application can authorize
sending credentials to the canonical origin. The transport rejects more
than 4096 bytes, controls and non-ASCII before resolving, and never
forwards this value to a resolver or redirect. Do not pass a header
line or a value selected by page content. Only `stream_exchange` and `exchange` take this argument.

## Incremental delivery

Use `fetch.stream::<State, Sink>` with the same grants, CA files, endpoints
and options as `get`. Replace the body buffer with `max_body` (0–65536 bytes)
and `@mutable state`. Implement `delivery.Consumer<State>` in Omega with
`reaches none`. See [the record consumer](../../tests/routed_https/streaming.omg)
and include the pure [HTTP package](../../protocols/http/) as a direct
dependency to inspect `metadata.Block` fields.

The first callback has an empty body slice and the checked header block,
including repeated fields such as Set-Cookie in arrival order. It excludes
trailers. A 16 KiB bound applies to the serialized fields. A declared body
over budget fails before the first callback. A 304 response can advertise
a longer representation without sending it.

For HTTP/1.1 later callbacks carry 1–2048 body bytes each. Fixed and EOF-delimited
bodies can arrive before completion. Chunked data is delivered after
the complete chunk and its terminating CRLF have been checked. Callbacks
run synchronously on the request thread and count against the deadline.
Returning false stops before another socket read and yields CANCELLED.

During each callback, `response.length` is the body offset before the
slice. After `stream` returns it counts all offered bytes, including any
slice that caused cancellation. On timeout, truncation, malformed trailers
or other failures a prefix may already have been delivered. Commit
consumer state only on OK. For untrusted workloads, check status and
application policy before processing bytes.

The parser retains the same bounded HTTP input prefix in both modes.
Streaming avoids the 64 KiB staging buffer used by `get` and allows
early cancellation. It does not increase the response size limit.

## Compiler requirement

Use an Omega release with the Linux poll and clock lowering fixes. The
older f0013bcf compiler fails in the bundled Linux poll provider on
this graph. The native build and full descriptor trace passed with
[stock Omega b74e4359](https://github.com/CathedralOS/Omega/commit/b74e4359739bf9552b03f121240c735c51a1c224)
and its matching library. The package carries no compiler patches.

## Independent test

Use `make -f tests/routed_https/Makefile` with IPv6 loopback, Unbound,
nginx, OpenSSL 3 and the [DoH prerequisites](../doh/). The optional
`trace` target requires strace. Use absolute UNBOUND and NGINX_BIN
overrides as needed.

The fixture publishes a test alias with two IPv4 addresses and one
IPv6 address. A live excluded IPv4 peer shares the correct certificate.
A different peer has a trusted certificate valid only for the CNAME
target. Neither is permitted to receive an HTTP request. Exact logs
check the connected peer, SNI, ALPN, Host and request target. The trace
checks all resolver and target connections and their descriptor closure,
including an IPv6 refusal followed by a winning IPv4 connection.
An independent OpenSSL peer serves chunked and close-delimited bodies
and incomplete fixed-length and chunked bodies under negotiated HTTP/1.1.
The lab counts records that cross chunk boundaries, checks cancellation
at the head and during a rate-limited response, and observes a partial
prefix on timeout. It verifies the atomic buffer stays untouched for
the same timed-out request.
The resolver policy test uses a second Unbound listener with ALPN
`dot` and checks cross-transport isolation, epoch revocation, changed
address grants and origin TLS verification on cached answers.
Two independent alternative-port fetches and a direct fallback echo the
actual listener port. The fixture verifies all DNS questions and checks
that refused alternatives cause no contact.
The [HTTP/2 cases](../../tests/routed_https/http2.omg) cover a 1048577-byte
transfer, a one-byte shortfall in the budget, cancellation, wrong
certificate, missing ALPN, and selection of a distinct service port over
IPv6. The complete trace checks 155 socket contacts and closes.
Reserve loopback ports 30700–30710 for this test.
