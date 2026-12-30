# HTTP/3 browser navigation

Use [session.visit](session.omg) for one GET. The service combines
[HTTP/3](../http3/), the shared [browser policy](../navigation/#browser-profile-for-pools)
and a [same-host Alt-Svc hint](../../clients/alt_svc/). It retains
policy state across calls. Each call owns and closes its own UDP socket.

To require a secure DNS answer for the granted peer before any UDP
contact, use [validated navigation](../validated_navigation/#http3).

## Open a WebSocket

After a successful anonymous origin visit use [websocket.run](websocket.omg)
for a fresh extended CONNECT. Pass the active Session, partition, exact
canonical WSS grant, requested URL, source and peer address bytes, trust
file, timeout in milliseconds and mutable application state. Authorize
the numeric route in the caller. Use the same trust file and partition.
The shared [browser checks](../navigation/websocket.omg) normalize the
target and enforce same origin and HSTS. Recheck the grant on each call.
A TCP profile with the same trust path cannot substitute for QUIC.

Use the [HTTP/3 callback contract](../http3/websocket/) and inspect both
the returned outcome and Close code. The anonymous entry neither reads cookies
nor imports response headers into the browser. It never follows Alt-Svc
or redirects. A later navigation can use the same browser profile. The
[peer test](../../tests/http3/websocket/browser/main.omg) checks empty,
wrong-path, wrong-partition, changed trust, credentialed and revoked
sessions alongside navigation before and after a socket.

For an active SAME_ORIGIN page call `websocket.credentialed` with the
same arguments and a delivery function such as `Handler::react`.
This entry refuses an anonymous profile. It uses the HTTPS equivalent
of the WSS target to select up to 4 KiB of same-origin cookies, including
HttpOnly cookies. The browser checks and applies the opening response
before delivering Opened. A failed handshake or rejected response cannot
change cookies or HSTS. A later message failure does not roll back an
accepted response. Keep the profile exclusive for the whole exchange.

To require a subprotocol, use `websocket.protocol` with the same
arguments followed by the page's credential mode and one nonempty HTTP
token up to 128 bytes. An unsolicited, repeated, missing or different
selection closes the provider before any opening callback. The other
entries still request no subprotocol.

## Trust

A quiche PEM bundle **extends the provider's roots**. Give this service
a dedicated Session. The underlying browser checks the trust model as
well as the file path and partition. The same CA path cannot transfer
cookie or HSTS state between this service and a transport using a
replacement bundle. Keep the profile, service hint, endpoint grants,
CA path and native library configuration private to a trusted caller.
Serialize access and never import them from a document.

## Grant both transports for one anonymous origin

[selection.visit](selection.omg) accepts an initially empty `Profile`, a
partition, the original HTTPS grant, absolute CA path, QUIC source IP,
numeric peer, total timeout, initial wait and a slice of exactly one
Resource. The caller must authorize UDP and TCP on the same peer and
port, including OS source routing for TCP. Validate both trust models.
QUIC adds the PEM file to the provider roots. TCP uses the file as the
replacement trust store. No cookies, cache, alternate ports, proxies,
early data, upload or automatic redirect are available on this path.

Choose a positive initial wait shorter than the total (up to 300,000 ms).
On the first visit the [anonymous GET](../http3/fetch.omg) arms a receive
timer after flushing its first flight. Only a silent UDP timeout before
any datagram, established session or request can select TCP. Close UDP
first and discard the trial profile. The TCP browser receives the
remaining budget and rechecks the grant with a fresh trust profile.
Certificate errors, unusable datagrams and response timeouts cannot
cause a switch. The outer deadline gates publication. Native calls can
finish later, including GIO timeouts rounded to whole seconds.

Only read a page on a successful navigation. The result reports the
selected transport and whether this visit observed initial silence.
Later calls stay on that transport, including caller-approved redirect
hops. A changed peer, source, partition or trust file, a terminal error
or explicit `selection.revoke` closes the profile. Use a new profile for
another selection. See the [request and socket counts](../../tests/http3/selection/).
The TCP dependency declares NetworkResolveName for its general request
API. Selection always passes a pinned route with a numeric connectable.

## Calls

Start with a zeroed Session and supply the following arguments in order.

1. Mutable Session, browser credentials mode (OMIT or SAME_ORIGIN),
   nonzero partition, independently granted canonical HTTPS origin and
   an absolute PEM path.
2. Destination Origin for the exact origin port, or Alternative with
   an independently authorized UDP port. Alternative also requires an
   active matching advertisement. Grant the source interface and peer
   address separately on every call using four or sixteen octets each.
3. A timeout in milliseconds (1–300000) and a mutable
   [Resource](../navigation/model.omg). Fill the absolute URL in
   `address[..size]` and both byte limits. The encoded and decoded
   budgets apply independently, each capped at 64 KiB per response.

The browser prepares text URLs with IDNA, applies HSTS, checks the exact
origin and selects outgoing cookies before contact. An approved
alternative changes the UDP port and adds Alt-Used. SNI, certificate
verification and :authority retain the original DNS identity. There is
no system DNS, automatic fallback or redirect following. Ordinary
`visit` bypasses the [private page cache](#cache-one-pinned-page).

Check `outcome` first. Only navigation OK exposes `bytes[..page.length]`.
Check the HTTP status separately. REDIRECT returns a newly authorized
target and requires a fresh grant and hop budget to continue. The
`transport` code reports the underlying HTTP/3 result, or zero when
preparation failed locally or a fresh cache hit avoided transport.
A completed redirect response can change
cookies and HSTS even when its destination is refused. A failed TLS
handshake, incomplete body, unsupported coding or limit cannot commit
those updates.

`advertisement` reports the Alt-Svc policy decision or zero if unused.
For accepted pages and permitted redirects the service inspects one
complete field, accounts for a single valid Age and tracks expiry on a
monotonic clock. Duplicate fields, invalid ages and unsupported offers
cannot replace the hint. A clear directive removes it. A separate
authorization check precedes every use.

Use `preferred(@session, grant, partition, granted_port)` only when both
the ordinary origin and that alternate UDP port are authorized. Before
each visit it selects the origin unless the exact advertisement is live.
The transport checks again before opening the alternative. When only
the alternative is approved, pass `Destination::Alternative` directly.

A completed alternative visit or resource batch containing a 421 retires
the hint. It returns REFUSED with successful transport and REMOVED
advertisement. The entire response group is discarded before staging any
body, Set-Cookie, HSTS or new Alt-Svc fields. No GET is replayed. A later
request with an independent grant can select the origin again. Incomplete
transport failures produce no trusted response group. `Destination` case
numbers and `Result` member IDs are available for external serialization.
The live session and its grants stay private.

`leave_origin` clears the active origin, cookies and hint while retaining
the partition's HSTS rules. `revoke` permanently disables the session.
Rotate the whole Session on login, network, trust or partition changes,
even if the CA path stays the same.

## Cache one pinned page

Use [cached_page](session.omg) to revisit a single document on the
original UDP port. Supply the canonical origin, absolute CA path, source
address and a [numeric peer](../../clients/racing/race.omg) with a
nonzero grant identifier and the origin port. Each network hop opens
its own connection. The caller approves each redirect separately.

```omega
let result: |quic|::Result = blocks? |quic|::cached_page(
    @mutable app, mode, partition, origin, ca, source, peer,
    5000, reload, @mutable job
);
```

- The [shared navigation cache](../navigation/#cache-one-pinned-page)
  holds four decoded bodies in the caller's session. Browser URL parsing,
  IDNA, HSTS and grant checks run before every lookup. A fragment is
  excluded from the key. The path and query must match exactly.
- Only OK publishes bytes. Check `job.page.status` separately.
  `job.page.hit` identifies a reused representation. A fresh hit
  still checks the decoded byte limit. A hit with `validated` set
  means a successful conditional GET confirmed that representation.
  Reload forces contact. Expired entries never serve as a fallback.
- A change of numeric grant or credentials mode requires another
  unconditional GET. Selected cookies bypass the cache and accepted
  cookie mutations clear it. The adapter accepts no Authorization input
  and skips no-store responses. A combined `Vary` can select only
  `Accept-Encoding`, matched against the exact browser preference.
  Changed selectors on a 304 discard the candidate.
- Keep the profile, trust file contents, local interface and login stable
  until revocation. Do not call this API to bypass a resolver lease.
  There is no cache option on alternative ports, signed or confirmed
  address profiles or pooled pages.

## Cache anonymous subresources

Use [cached.resources](cached.omg) after `cached_page` on a direct
anonymous profile. The destination must be a numeric candidate on
the origin port. The worker validates the source family and [the
whole group](../navigation/#cache-anonymous-subresources) before
the first read.

```omega
let status: u8 = blocks? |cached|::resources(
    @mutable session, partition, grant, ca, source, peer, 5000, reload, @mutable sheets[..count]
);
```

An enclosing authorization can use `resources_until` with an absolute
deadline in Linux monotonic milliseconds after the timeout argument.
Each slot uses the earlier deadline. For signed addresses, use the
[validated group](../validated_navigation/README.md#load-cached-resources-for-that-page)
to require a fresh match and clear partial results on failure.

The document and its children share four slots. While reading the
group, preserve slots needed by later jobs. If all are needed, deliver
a new response without storing it. The [shared eviction rule](../navigation/#cache-anonymous-subresources)
keeps the same four body buffers. Misses run serially
with a new QUIC connection for each of them. Each transfer gets at
most five seconds under the remaining group budget. The existing
concurrent API continues to multiplex independent requests on one
connection. Only an OK group makes the bodies usable. Always check
their media types and integrity metadata.

### Share a connection between cache misses

Use [cache_pool.resources](cache_pool.omg) for one to eight same-origin
sheets on the direct peer. Pass the active page credential mode,
either `OMIT` or `SAME_ORIGIN`. Supply a total budget from 1 to 5000 ms.
This budget includes the full grant check before the first lookup.

```omega
let status: u8 = blocks? |cache_pool|::resources(
    @mutable session, |browser|::OMIT, partition, grant, ca,
    source, peer, 5000, reload, @mutable sheets[..count]
);
```

An all-fresh group binds no socket. The first miss opens the connection.
Each later miss receives the next HTTP/3 request stream ID, including
when local hits intervene. The browser processes representations and
cookie changes in document order. A conditional replacement can update
one entry without affecting the next request’s validator. The existing
parallel discovery API remains available for independent cold requests.

Use the bodies only on OK. A redirect, a missed deadline or a server
GOAWAY preventing another GET stops delivery. Prior responses can still
update the profile. The connection closes before return. There is no
implicit TCP retry, automatic alternative or new address selection.

Use `cache_pool.resources_until` with an additional absolute deadline
in Linux monotonic milliseconds immediately after the timeout argument.
It bounds preflight and every stream in the group. For a signed address,
use the [validated group](../validated_navigation/README.md#load-cached-resources-for-that-page)
to verify the address and erase all partial results on failure.

## Private same-origin subresources

Use the active direct page grant and pass its credential mode before
the partition. Follow the shared [private cache rules](../navigation/#private-same-origin-subresources)
for credential selection, slot invalidation and failure. The anonymous
entries keep their existing restrictions.

```omega
let status: u8 = blocks? |cached|::resources_with_credentials(
    @mutable session, |browser|::SAME_ORIGIN, partition, grant, ca,
    source, peer, 5000, reload, @mutable sheets[..count]
);
```

## Binary transfers

Use [transfer.transfer](transfer.omg) for a same-origin GET, POST or PUT
with filtered response metadata and bounded callbacks. Each call owns
one new connection to the exact origin port. Supply a separate grant
for the source interface, numeric peer, origin, method, normalized path
with query and any upload content. Verify the path against the effective
URL after IDNA and HSTS. Never derive permission from untrusted input.

```omega
let limits: |binary|::Options = |binary|::Options {
    method: |h3|::PUT, upload_length: 131091, max_response: 65536,
    total_ms: 5000, response_ms: 4000
};
let result: |stream|::Result = blocks? |binary|::transfer::<Input, State, provide, publish>(
    @mutable session, |browser|::SAME_ORIGIN, partition,
    origin, granted_method, "/upload", address, ca, local, peer,
    limits, @mutable input, @mutable state
);
```

- `total_ms` bounds the connection including the handshake (1–300000).
  `response_ms` starts at request submission and includes upload time.
  It must be positive and at most the total budget. Synchronous callbacks
  must enforce their own time bounds. Give them only the services needed
  by the trusted application.
- GET requires a zero length. POST and PUT require 1 byte through
  256 MiB. Writes send the authorized Origin, a fixed Content-Length and
  application/octet-stream. The [producer](../http/streaming/source.omg)
  receives the exact offset and a borrowed window of at most 4096 bytes.
  Return the initialized length or zero to cancel.
- `transfer` requests identity coding. The [sink](../navigation/stream.omg)
  receives a 2xx status and optional Content-Type with empty bytes, then
  borrowed spans of up to 2048 bytes. Return false to cancel. Redirects,
  non-2xx statuses, any Content-Encoding and ambiguous singleton headers
  stop delivery before the first callback. Set `max_response` to a positive
  byte count up to 16 MiB.
- Check navigation `outcome` and HTTP/3 `transport` before trusting the
  result. Earlier spans may have reached the sink even after cancellation,
  timeout or another failure. A write can have taken effect. There is no
  retry, replay, alternate service or redirect handling on this path.
  The [shared browser policy](../navigation/#authenticated-streaming-requests)
  commits cookies and HSTS only on success. OMIT suppresses cookie selection
  and storage. Use SAME_ORIGIN only with a same-site caller.

### Stream a decoded GET

Opt into content negotiation with [transfer.get_decoded](transfer.omg).
Only a GET grant with zero upload length is valid. Keep the same
origin, path, peer, profile and callback checks as for `transfer`.

```omega
let limits: |binary|::Options = |binary|::Options {
    method: |h3|::GET, upload_length: 0, max_response: 1048576,
    total_ms: 5000, response_ms: 4000
};
let result: |stream|::Result = blocks? |binary|::get_decoded::<State, publish>(
    @mutable session, |browser|::OMIT, partition, origin,
    "/download", address, ca, local, peer, limits, 262144, @mutable state
);
```

Here the encoded limit is 262144 bytes. The decoded limit is
`limits.max_response`. Each is independent, positive and at most 16 MiB.
The [streaming reader](../http/streaming/reader.omg) supports the same
encodings as page navigation. After an accepted head it sends decoded
spans of up to 2048 bytes. `delivered` counts bytes presented to the
sink, including a rejected span. The response timer and total deadline
are checked during expansion and after the callback returns.

Treat every span as provisional. An invalid checksum, truncated stream
or trailing bytes can invalidate previously delivered data, even after
the authenticated HTTP stream completes. Commit the output only after
both navigation and transport succeed. Returning false cancels further
delivery. Bound the wait in the callback itself. A blocked callback
holds the connection until it returns.

The [test build](../../tests/http3_browser/build.omg) uses a pure sink.
When the sink needs application services, admit them for the browser
adapter. Its `drive` and `receive` callbacks own the handoff between
providers. Direct imports for HTTP fields and QUIC request types can
remain unprivileged.

## Content decoding

The browser asks for `gzip, deflate, br, zstd` and accepts an unencoded body
or one complete stream in one of those formats. Deflate requires a
zlib wrapper. Stacked and duplicate Content-Encoding fields, unsupported
formats, malformed input, incomplete streams and trailing bytes fail
closed. There is no fallback to the coded body.

The QUIC provider checks Content-Length on the encoded representation.
For buffered pages the [HTTP decoder](../http/representation.omg)
consumes it in 2048-byte windows and writes to a separate bounded buffer.
This uses GIO, GLib, libbrotlidec and libzstd. A zstd response must use
one standard frame with at most 8 MiB of history. The browser publishes only decoded
bytes and reports their length. An output budget failure can return
navigation LIMIT with transport OK. The timeout covers the transport.
The final local decode uses byte limits, with no interruptible callback.

## Ordered pages

Use [ordered.pages](ordered.omg) for one to eight consecutive GETs on
a single authenticated connection. Pass the Session, credential mode,
partition, canonical HTTPS origin, CA path, numeric source and peer,
one timeout in milliseconds and a mutable slice of Resources. Fill
each slot's address, size and byte limits as for `visit`. Only the
direct origin port is available. All addresses must already be allowed
at preflight. A mixed-origin tail prevents even the first request.

Each complete page applies HSTS, cookies and service hints before the
next request is prepared. The worker rechecks policy and selects cookies
again for every URL. Stream IDs are 0, 4, ..., 28 in order. Each request
has fresh headers and body state. The socket, QUIC, TLS and QPACK state
last for this call. Rotate the Session when the peer or authority changes.

Check the aggregate result and the outcome and HTTP status of each
slot. A redirect stops the sequence. To follow it the caller must grant
another hop in a fresh call. A transport failure, deadline or GOAWAY
can leave an accepted prefix. Earlier committed profile changes remain
in effect. After successful preflight, uncompleted slots have no usable
body. Ignore all slots after preflight refusal. No failure triggers a
reconnect or replay. The worker closes the socket on every return after
binding it.

See the [ordered example](../../tests/http3_browser/ordered.omg) for
eight pages, cookie replacement, omitted credentials, HSTS, an expired
sequence, authority refusal, revocation and a peer that retires after
one GET. The [peer check](../../tests/http3_browser/ordered.awk) counts
methods and compares paths and credentials. In debug mode it checks stream
IDs, the parent QUIC connection and the peer's GOAWAY.

## Choose another group while the connection stays open

Use [ordered.serve](ordered.omg) when the next URL depends on a response.
The callback uses the same [Decision and Next](../http/rounds.omg) as
[HTTPS over TCP](../navigation/). The connection belongs to one call.
It cannot move to a different origin, address, partition or trust profile.

```omega
let result: |quic|::Result = blocks? |ordered|::serve::<State, refill>(
    @mutable app, |browser|::SAME_ORIGIN, partition, origin, ca,
    source, peer, 30000, 64, @mutable state, @mutable slots[..], 1
);
```

Initialize one to eight slots and pass the initial count last. The
total request budget here is 64, with a supported range of 1–1024.
One monotonic deadline covers the full operation including callbacks.
Keep synchronous callback waits bounded. An expired callback cannot
start another request, even if it returns a complete group.

After a fully accepted group, `refill` receives the caller's mutable
state and slots, completed count and remaining budget. It has no
reference to the mutable profile or transport. Inspect each outcome
and status before consuming the body. Copy any results needed later
before replacing slots. Return Finish to close, Cancel to stop with
cancellation, or Submit with a positive count within both slot capacity
and remaining budget. Fill each submitted URL and both limits.
Every new group passes whole-group preflight before another GET can
leave the socket. Every page still reselects credentials.

At exhaustion, retirement or an interrupted group, the final slots
remain with the caller. There may be no callback for that last group.
A server GOAWAY with an outstanding tail preserves accepted responses
and reports transport GOAWAY. Ignore all slots for a refused preflight.
The connection closes on every exit. See the [application](../../tests/http3_browser/pool.omg)
for refill, cancellation, delayed input and cross-origin refusal.

## Concurrent resources

Use [group.resources](group.omg) after binding a page to this origin.
Supply the same arguments as `visit`, replacing the final Resource with
a mutable slice of one to eight slots. All addresses are checked before
binding UDP. One private QUIC connection carries the entire group.
Every stream sees the same pre-dispatch cookie and HSTS state, including
requests that wait for the peer to grant additional stream credit.
The nginx tests exercise both 128 and one concurrent request stream.

The provider stages at most eight 64 KiB encoded bodies and eight
64 KiB decoded bodies in order of input slots. It validates all responses before
committing any header updates. A failed transfer, unsupported coding or
staging failure discards the entire group. Reserve several MiB of stack
for the caller's slots, staging, header buffers and transport.

On aggregate OK check each slot separately. A valid same-origin redirect
can coexist with successful bodies and a refused redirect. Handle them
as in `visit`. Header updates take effect in input order, independent
of network completion order. The result's advertisement field describes
the last processed offer. A group never retains a live connection or
starts another request by itself.

The [resource example](../../tests/http3_browser/resources.omg) verifies
eight streams sharing a single UDP source port, cookie replacement order,
omitted credentials and rollback when a sibling returns invalid
Brotli data.

## Navigate between approved origins

Use a fresh [sites.Profile](sites.omg) for anonymous page navigation.
Call `sites.add(@mutable profile, origin, local, peer)` once per canonical
HTTPS origin and check every return value. Supply one fixed local address
and one direct numeric peer per origin. The peer must have the same
address family as the local address and the exact HTTPS port. Duplicate
origins and a ninth entry fail. Only the trusted caller can set these
grants. Keep the profile private. The first load seals the table.

```omega
let outcome: u8 = blocks? |sites|::load::<Discovery, Links>(
    @mutable profile, partition, ca, @mutable job, @mutable plan, @mutable sheets[..]
);
```

Set the URL and limits as for a document below. Start with HTTPS.
The shared [origin checks](../navigation/origins.omg) require a grant
on the first URL and each of up to five redirects after HSTS processing.
Every network hop uses a fresh QUIC connection and a five-second budget. The
trust path, partition and HSTS rules survive origin changes. No cookies,
caller headers, alternative services, DNS lookup or TCP fallback apply.

To [cache one page](#cache-one-pinned-page) without discovery, call
`sites.get` with the same profile and the reload flag.

```omega
let outcome: u8 = blocks? |sites|::get(
    @mutable profile, partition, ca, reload, @mutable job
);
```

The profile retains only the active origin's decoded pages. A denied
destination leaves the active origin intact. Switching to a granted
origin discards its predecessor's bodies and validators before the next
handshake, even when certificate verification subsequently fails.
A redirect carries neither a validator nor credentials to the next
origin. Each hop looks up its own normalized URL.

With `sites.load`, discovery can return zero through eight requests for the final document's
own origin. Even another listed origin is out of bounds for a child.
Only consume results on `OK` after checking each page. The job then holds
the final URL and redirect count. Failure clears its document length.
Use `sites.revoke` to close the profile to further requests.

## Document and linked resources

[document.load](document.omg) keeps the page connection open for one
same-origin group. It uses the direct origin port, one granted local
interface and one granted numeric peer. Use the ordinary `visit` and
`resources` calls for independently authorized groups, alternative ports
or resolver checks that must run again before each group.

Pass a Session, credentials, partition, origin grant, CA, source, peer,
timeout in milliseconds, one mutable document Resource, discovery state
and a mutable slice of up to eight child Resources. Supply a
[Discover implementation](../http3/dependent.omg) as the static callback.
The callback runs only for a complete, decoded 200 response. It can use
page memory to parse the document. It receives neither the socket nor
the session. Validate the document type and fill each selected child's
URL and byte limits. Return Ready with the count, including zero, or
Cancel to stop. See the [example](../../tests/http3_browser/document.omg).

Page metadata, including cookies and HSTS, takes effect before discovery.
Before any child is submitted the browser rechecks all addresses and
takes one cookie snapshot. The ordinary concurrent-group checks apply.
An invalid entry stops the entire group. Redirects end the page call
without discovery. The application must authorize each later hop afresh.
One deadline covers both exchanges. Native calls, parsing and local
decoding cannot be interrupted. A failed group never retries on a new
connection. Check the aggregate result and each Resource before use.
An accepted page can already have updated the profile when discovery
or the group fails.

## Verification

Use the [quiche build](../http3/) and nginx with HTTP/3. Run
`make -f tests/http3_browser/Makefile trace` on Linux with strace
and OpenSSL, gzip, brotli, zstd and pigz. The [loopback application](../../tests/http3_browser/main.omg)
uses nginx QUIC on ports 35448 and 35449. The fixture observes SNI,
host, Alt-Used, cookies and paths. It checks 178 socket bindings with
matching closes, including a wrong certificate, and no contact with a
denied alternative. Two concurrent lower-level requests verify distinct
cookie fields within the same connection.

The [page cache cases](../../tests/http3_browser/cache.omg) compare
[90 expected GETs](../../tests/http3_browser/cache.txt) against nginx.
They check an IDNA alias, gzip, query separation, fresh hits, reload,
Age, date and tag validators, changed representations, duplicate Vary
lines, wildcard refusal and cookie invalidation. A changed tag on 304 discards the old body. An
unauthorized route and invalid request fields cannot bind a socket.

The [cache stream check](../../tests/http3_browser/conditions.awk)
compares both modes for the same 24 requests. The separate mode used
24 connections. The pooled mode used 14, including the unpooled sign-in
and mode changes. An additional pair of visits interleaves local reads
with date and ETag checks on streams 0 and 4. A retiring server sends
GOAWAY with the first reply. Its second URL must remain unsent.

The [two-origin transcript](../../tests/http3_browser/paired.txt) uses
the same path and query on two servers with distinct ETags. Only local
reloads send validators. It checks a refused redirect, an authorized
switch followed by a failed certificate check, and the redirect limit.

The [navigation cases](../../tests/http3_browser/sites.omg) and
[peer log check](../../tests/http3_browser/sites.awk) exercise two names
on separate loopback addresses. They check HSTS, origin and port changes,
redirect exhaustion, and the absence of credentials. A linked stylesheet
shares the final connection on stream 4. Other hops use stream 0 on
distinct connections.

The [refill log check](../../tests/http3_browser/pool.awk) follows eleven
GETs across six submissions from stream 0 through stream 40 on one
connection. It checks HSTS, credential scope, fresh connections, the
absence of rejected requests, and GOAWAY on a second numeric peer.

The [transfer cases](../../tests/http3_browser/transfer.omg) compare
131091-byte uploads byte for byte with nginx request files. A loopback
TCP upstream inside the nginx fixture waits for the full body. The client
uses only UDP. The [request transcript](../../tests/http3_browser/transfer.txt)
checks cookie scope, coding, method and exact write counts for 307 and 421.
A cancelled producer, cancelled reader, timeout, invalid response fields
and over-budget reply all leave the prior cookie intact. Decoded GETs
compare each span against a 131091-byte pattern, including a multi-packet
zlib stream, highly compressed gzip and Brotli, cancellation, timeout,
malformed endings, independent limits and a cookie replacement on success.

The [response timer cases](../../tests/http3_browser/deadlines.omg) use
a rate-limited response and a short sibling. With one stream permitted
the peer receives the sibling only after cancellation releases credit.
The debug run checks STOP_SENDING with H3_REQUEST_CANCELLED on stream
zero. Both stream limits require all 178 sockets to close.

Use `make -f tests/http3_browser/Makefile streams` with nginx built
with `--with-debug` for independent stream IDs. The [log comparison](../../tests/http3_browser/document.awk)
matches per-request access entries to HTTP/3 receive stream IDs and the
parent QUIC connection. The page uses stream 0. The eight children use
streams 4 through 32. A fresh page starts on another connection.
Refused and empty selections, a cross-origin tail, a redirect, a 404
response and a malformed coded page produce no child requests.

The [coding cases](../../tests/http3_browser/content.omg) verify a
64 KiB decoded gzip response with a 512-byte wire allowance, multi-window
Brotli, Zstandard and deflate on the same connection, independent input/output
limit failures, trailing, truncated and duplicate codings. A lower-level
exchange verifies that ordinary HTTP/3 clients send no new negotiation
field.

## Confirm the granted address over QUIC

Use [confirmed.visit](confirmed.omg) to require both an HTTPS record
offering `h3` for the original origin and an A or AAAA record matching
the granted destination. [The peer test](../../tests/doq/site.omg)
shows separate resolver and site grants. Supply exactly one resource.
Both PEM files extend the provider roots. Neither file pins a single CA.

The browser checks the URL and numeric grant before disclosing the name
to [DNS over QUIC](../doq/). After confirmation it selects cookies
under the current policy. The GET budget is capped by both the remaining
request time and the shorter DNS lifetime. An address hint, a different
port, a missing binding or a mismatching address stops before site contact.
No alternate port or fallback is attempted. Inspect `page.outcome` first.
The separate `resolution` records what happened before the site exchange.

Run `make -f tests/doq/Makefile trace` for the Knot and ngtcp2 test on
isolated loopback. Both valid GETs and one wrong site trust bundle reach
the site port. A wrong site name avoids DNS entirely. An incompatible
protocol stops after the HTTPS lookup. This profile trusts the resolver.
Use [validated navigation](../validated_navigation/) for local DNSSEC.

### Scoped cached visits

[cache_pool.serve](cache_pool.omg) accepts the same
[document and child decisions](../navigation/README.md#keep-a-document-and-its-children-on-one-pinned-connection)
as the TCP browser. Pass the authorized source and numeric peer for the
entire visit. Local hits consume no stream. The first wire request opens
one connection. Subsequent reads use ordered streams on that connection.
GOAWAY ends the visit without reconnecting, replay or transport fallback.
The [journey fixture](../../tests/http3_browser/journey.omg) exercises
stream credit one and 128, including cancellation and expiry during refill.
