# HTTP/3 browser navigation

Use [session.visit](session.omg) for one GET. The service combines
[HTTP/3](../http3/), the shared [browser policy](../navigation/#browser-profile-for-pools)
and a [same-host Alt-Svc hint](../../clients/alt_svc/). It retains
policy state across calls. Each call owns and closes its own UDP socket.

To require a secure DNS answer for the granted peer before any UDP
contact, use [validated navigation](../validated_navigation/#http3).

## Trust

A quiche PEM bundle **extends the provider's roots**. Give this service
a dedicated Session. The underlying browser checks the trust model as
well as the file path and partition. The same CA path cannot transfer
cookie or HSTS state between this service and a transport using a
replacement bundle. Keep the profile, service hint, endpoint grants,
CA path and native library configuration private to a trusted caller.
Serialize access and never import them from a document.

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
no system DNS, automatic fallback, redirect following or response cache.

Check `outcome` first. Only navigation OK exposes `bytes[..page.length]`.
Check the HTTP status separately. REDIRECT returns a newly authorized
target and requires a fresh grant and hop budget to continue. The
`transport` code reports the underlying HTTP/3 result, or zero when
preparation failed locally. A completed redirect response can change
cookies and HSTS even when its destination is refused. A failed TLS
handshake, incomplete body, unsupported coding or limit cannot commit
those updates.

`advertisement` reports the Alt-Svc policy decision or zero if unused.
For accepted pages and permitted redirects the service inspects one
complete field, accounts for a single valid Age and tracks expiry on a
monotonic clock. Duplicate fields, invalid ages and unsupported offers
cannot replace the hint. A clear directive removes it. A separate
authorization check precedes every use.

`leave_origin` clears the active origin, cookies and hint while retaining
the partition's HSTS rules. `revoke` permanently disables the session.
Rotate the whole Session on login, network, trust or partition changes,
even if the CA path stays the same.

## Content decoding

The browser asks for `gzip, deflate, br` and accepts an unencoded body
or one complete stream in one of those formats. Deflate requires a
zlib wrapper. Stacked and duplicate Content-Encoding fields, unsupported
formats, malformed input, incomplete streams and trailing bytes fail
closed. There is no fallback to the coded body.

The QUIC provider checks Content-Length on the encoded representation.
After authenticated completion the [HTTP decoder](../http/representation.omg)
consumes it in 2048-byte windows and writes to a separate bounded buffer.
This uses GIO, GLib and libbrotlidec. The browser publishes only decoded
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
and OpenSSL, gzip, brotli and pigz. The [loopback application](../../tests/http3_browser/main.omg)
uses nginx QUIC on ports 35448 and 35449. The fixture observes SNI,
host, Alt-Used, cookies and paths. It checks 36 socket bindings with
matching closes, including a wrong certificate, and no contact with a
denied alternative. Two concurrent lower-level requests verify distinct
cookie fields within the same connection.

The [response timer cases](../../tests/http3_browser/deadlines.omg) use
a rate-limited response and a short sibling. With one stream permitted
the peer receives the sibling only after cancellation releases credit.
The debug run checks STOP_SENDING with H3_REQUEST_CANCELLED on stream
zero. Both stream limits require all 36 sockets to close.

Use `make -f tests/http3_browser/Makefile streams` with nginx built
with `--with-debug` for independent stream IDs. The [log comparison](../../tests/http3_browser/document.awk)
matches per-request access entries to HTTP/3 receive stream IDs and the
parent QUIC connection. The page uses stream 0. The eight children use
streams 4 through 32. A fresh page starts on another connection.
Refused and empty selections, a cross-origin tail, a redirect, a 404
response and a malformed coded page produce no child requests.

The [coding cases](../../tests/http3_browser/content.omg) verify a
64 KiB decoded gzip response with a 512-byte wire allowance, multi-window
Brotli and deflate on the same connection, independent input/output
limit failures, trailing, truncated and duplicate codings. A lower-level
exchange verifies that ordinary HTTP/3 clients send no new negotiation
field.
