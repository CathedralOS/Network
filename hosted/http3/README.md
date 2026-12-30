# HTTP/3 over QUIC v1

For ordered stream bytes and static QPACK offline, see the
[HTTP/3 wire reader](../../protocols/http3/).

For RFC 9220 extended CONNECT see [WebSockets over HTTP/3](websocket/).
For an anonymous coded GET with a first-datagram deadline, use
`fetch.first_get`. The returned Trial reports initial UDP silence.
Only the [browser adapter](../http3_browser/#grant-both-transports-for-one-anonymous-origin)
can select another authorized transport.

For request and response bodies start at [fetch.omg](fetch.omg). Both single-request calls enter `batch`,
which dispatches through [requests.omg](requests.omg). Follow
[admission.omg](admission.omg) for origin grants, body ranges and cookies.
[exchange.omg](exchange.omg) owns the UDP socket through teardown and
publishes the batch after a successful close. [addresses.omg](addresses.omg) handles route
admission and native address layout. [transport.omg](transport.omg)
drives the HTTP/3 lifecycle. [quic.omg](quic.omg) owns QUIC setup, datagram
exchange, provider timers and teardown. The private [path](model.omg)
holds the handle and socket coordinates. Follow
[streams.omg](streams.omg) for request submission, response fields and
body reads, or [provider.omg](provider.omg) for the native ABI.

This optional Linux x86-64 package serves one to eight concurrent authenticated GET, POST and PUT requests. Omega
chooses the authority, runs the datagram loop, drives timeouts and validates
the decoded response. Cloudflare quiche 0.30.2 supplies QUIC, HTTP/3, QPACK
and TLS 1.3 through its BoringSSL backend. See the [application
build](../../tests/http3/build.omg) for required services. No linked
provider is needed for [response field tests](../../protocols/http/response_fields.omg).

For a cross-origin GET from an existing page, use [quic.get_from](../cors/#anonymous-reads-on-http3).
It checks the destination, preflight and sharing rules. The lower-level
`fetch.anonymous` is a transport primitive for trusted adapters. It sends
only GET or explicitly granted OPTIONS, a canonical HTTPS Origin,
identity coding and fixed [request fields](../../protocols/http/request_fields.omg).
`fetch.anonymous_coded_get` accepts only GET, negotiates gzip, deflate
and Brotli, and returns encoded bytes. Keep raw transport responses
private until sharing is authorized and decoding has succeeded.
The [streaming CORS entry](../cors/#streaming-anonymous-responses)
uses `fetch.anonymous_download` for independent header, idle and total
deadlines. It checks the raw head and filters fields before delivery.

For an identity-coded interval use
[range.get_from_quic](../cors/#read-one-interval). The trusted adapter
checks preflight before sending If-Range and requires a matching 206
before publishing any bytes. Buffered GETs reject these fields.

For a [cross-origin binary PUT](../cors/#send-one-binary-put), use
`put.put_to_quic`. The trusted adapter verifies a fresh preflight
before calling `fetch.anonymous_put` with a nonempty upload. Flow
control keeps an unsent suffix in the ordinary upload window. The
response decoder and callbacks never need the request body.

For HSTS, cookies, IDNA and Alt-Svc across navigations, start with
[HTTP/3 browser navigation](../http3_browser/). It keeps browser state
separate from the replacement trust model used by other transports.
For one accepted document followed by up to eight linked GETs, use the
[browser document API](../http3_browser/#document-and-linked-resources).

## Calling the client

Pass an independent grant such as `https://fixture.test:35443`, a full
ASCII URL, the selected local interface and an authorized
peer (four octets each for `get`, sixteen each for `get6`), an absolute PEM bundle path, a deadline interval
in milliseconds (1–300000) and a body slice of up to 16 MiB. Only DNS
names over HTTPS are supported. Prepare IDNA and authorize both the origin
and the chosen address before entering the provider. Never accept trust
settings, grants or interface choices from page content.

The [URL package](../../protocols/url/) supplies the canonical origin,
server name, port, authority and origin-form path. Enable peer verification
and offer only h3. The additional PEM bundle extends provider defaults.
It is **not** an exclusive trust store or a certificate pin. Use a trusted
process environment, including the native library search paths. The host
loads native code with process privileges.

Use `batch` with a slice of one to eight requests. Fill URL bytes,
length and response capacity for each entry. Source and peer must both
be IPv4 or both IPv6. IPv6 permits ::1, 2000::/3 and fc00::/7. There is
no scope ID for link-local addresses. All URLs must match the same grant.
Preflight validates the entire batch and the sum of the capacities
before creating a socket. The response at index i belongs to stream
4*i. Its body starts after the sum of prior **capacities**, even when
a prior response used fewer bytes.

The client submits requests in order as the peer grants stream and
header credit. A peer that allows one active request at a time can
serve the full batch on one connection. When quiche cannot queue a
header block, the client processes the other streams and waits for
credit under the original deadline. A submitted request is never
replayed. An upload producer runs only after its headers are queued.

The deadline and 16 MiB output limit apply to the entire batch.
A stream error or a deadline while waiting for credit fails the batch.
Some requests may already have reached the peer. The caller must
discard the whole output on failure.

Use `batch_with_headers` with an additional mutable slice of exactly
one Block per request to retain final response fields. Give the
application a direct dependency on `protocols/http` to read the Block
and Field members. See [grouped](../../tests/http3/main.omg).
The [shared layout](../../protocols/http/metadata.omg) preserves repeated
fields and order. Use the recorded spans for names and values. The status
is separate. Treat these bytes as sensitive, including any Set-Cookie.
The client never follows Location or sends a cookie on its own.

`exchange` adds an explicit Route and a slice of Cookie values before
the arguments of `batch_with_headers`. Use Direct or Alternative with
the same [Alt-Svc requirements](../../clients/alt_svc/) as `batch_via`.
For a trusted caller only, supply exactly one already authorized cookie
field value per request. Zero length omits the field. Each value is at
most 4096 printable ASCII bytes. A single invalid field rejects the
entire group before binding a socket. Existing GET, POST and PUT entry
points send no cookies. Never trust a page or an arbitrary header list
to select these credentials.

`exchange_coded` adds a fixed Accept-Encoding request for gzip, deflate
and Brotli. It follows the same route, cookie and grant contract as
`exchange`. Each capacity and resulting length still counts encoded
bytes. Use the [browser adapter](../http3_browser/#content-decoding)
for checked decoded content.

`conditional` is the single direct coded GET for the
[private page cache](../http3_browser/#cache-one-pinned-page). Only
a trusted caller may select its validator. An empty value sends no
condition. A nonempty value must be a single HTTP entity tag or an
[IMF-fixdate](../../protocols/http/date.omg), at most 256 printable
ASCII bytes. Select the field with the `etag` flag. A condition with
a cookie is refused before contact. The browser checks a 304 against
the matching stored representation before using any body.

The opt-in header buffer holds 64 ordinary fields and 16384 bytes per
response, including the four formatting bytes per field. Exceeding either
bound fails the batch with LIMIT. On failure all output Blocks retain
their prior values. On success use only the first count entries and length
bytes. As with the body, use outputs only after checking the whole batch.

Only OK makes the HTTP status and first `length` bytes available. Check
the status, including redirects or errors. Discard any partial writes on
failure. HANDSHAKE reports a transport rejection before establishment and
does not distinguish a certificate error from other QUIC failures.
For the basic fetch calls REFUSED precedes socket creation. TIMED_OUT covers the datagram exchange.
The deadline cannot interrupt synchronous native calls or file access.

Each basic fetch call creates a new socket and connection. A pinned peer and disabled
migration allow a single send destination. Readiness waits are bounded by
the smaller of the QUIC timer and remaining budget. Connection and stream
windows are capped at 1 MiB and 512 KiB. The profile accepts up to 32 KiB
per decoded field section, names through 256 bytes and values through
8192 bytes. It rejects trailers, duplicate lengths, malformed pseudo-fields
and body-length mismatches. Body bytes retain any content coding. There
is no cookie or browser policy, automatic redirect, pool,
0-RTT, connection migration, HTTP/2 fallback or connection reuse across calls.
Opaque handles are private. Native structures use the Linux x86-64 layout
in quiche.h, with 16-byte sockaddr_in, 28-byte sockaddr_in6, 32-byte receive info, 288-byte
send info and 32-byte header descriptors. Treat an ABI upgrade as a
reviewed dependency change.

## Observe a direct GET batch

Call `fetch.observe` with the arguments for `batch_with_headers` and
a mutable [timing.Report](timing.omg). To skip field retention pass
a zero-length header slice. The big output buffers and per-request
capacity rules are identical. No clock samples are collected for the
ordinary batch APIs beyond those already needed for deadlines.

All times are elapsed microseconds on the same local monotonic clock.
Measurement starts after admission, before generating the connection ID
and binding UDP. It ends after teardown and result collection. A refused
grant clears a previous report and has count zero. After admission the
count is the number of requested streams. `established` means the HTTP/3
session was created on the authenticated connection. Only then use
`ready_us`. This includes local setup. It is not a network RTT.

Read only the first `count` streams in request order. Each phase adds
valid fields to the preceding phase. A valid timestamp may be zero.

| Phase | New evidence |
| --- | --- |
| Waiting | Request admitted, no stream ID assigned |
| Submitted | quiche accepted the request at `submitted_us` on `stream_id` |
| Headers | Final response headers accepted at `headers_us` |
| Complete | Stream ended and length checked at `complete_us` |

The timestamps describe provider observations. They include time spent
servicing other streams. Never add their durations to compute elapsed
time. A LIMIT, timeout or connection failure can leave partial phases.
Check the **batch** outcome before consuming any response bytes or fields,
even for streams marked Complete. Timings and stream IDs can identify
traffic. [Schema checks](../../tests/schema/transfers.omg) exercise the
numbered fields and phases without networking privileges.

## Separate connections on a shared UDP socket

Use [shared.exchange](shared.omg) for one to four anonymous GETs which
may share a local port but need **independent QUIC and HTTP/3 sessions**.
For several requests in one authenticated connection use `fetch.batch`.
Sharing a socket makes origins linkable and exposes the allocation order.
Choose this profile only inside a single authorized privacy group.

- Pair each `fetch.Request` with a `shared.grant` containing the trusted
  canonical HTTPS origin and a deadline budget of 1–300000 ms. Supply
  the numeric source and approved peer address (both IPv4 or both IPv6),
  absolute trust file path, output buffer up to 16 MiB and a controller.
  The peer port and TLS name come from each checked URL. A bad grant or
  insufficient aggregate capacity refuses the group before binding.
- Response buffers follow request order, at offsets given by the sum of
  prior capacities. Check the outer `outcome` for socket errors and then
  every `responses[job_index].outcome` for its own result. Read only the
  successful length. A 404 can be a complete response. After a successful
  bind the provider clears each failed job's output region. Preflight or
  bind failure leaves the buffer unchanged.
- The [event loop](multiplex.omg) advances all active jobs before the
  next read, polling the controller before each step. Return false for
  one job to stop it without flushing pending output. Socket waits are
  capped at 25 ms and bounded by QUIC timers and request deadlines.
  Timers start before preflight. One deadline or bad certificate does
  not cancel the others. A socket failure or 524,288-step limit ends the
  group. These are cooperative checks and cannot preempt a native call.
- Each connection uses a [provider-issued prefix](../../stack/quic/)
  and 12 bytes from the system random service. The provider checks
  the whole destination ID and exact peer before passing a datagram to
  quiche. `routed` counts submissions, including bytes the endpoint can
  still reject. `ignored` counts unrouted or oversize packets. Only
  quiche handles protected fields and certificate verification. This
  profile has no migration, ID rotation, cookies or connection reuse
  across calls. A stalled or flooded socket can still affect every job.

The [isolated fixture](../../tests/http3/shared/main.omg) uses the
normal HTTP/3 test command below. On each loopback family the
[ngtcp2 log check](../../tests/http3/shared/peer.awk) verifies one
client port, four independent connections and four different paths on
stream zero. A separate run pairs a successful 32 KiB download with a
silent peer, an interrupted handshake and a wrong certificate name.
It also tests capacity failure after valid preflight and checks that
a refused final job prevents the entire group from opening a socket.

## Ordered GETs

[ordered.omg](ordered.omg) serves the [ordered browser API](../http3_browser/#ordered-pages).
The same private socket and HTTP/3 connection carry up to eight successive
requests. The browser preflights the list, then the transport rechecks
each URL and outgoing Cookie against the grant. One deadline covers
the whole sequence after preflight. No connection handle is exported.

On a valid server GOAWAY, quiche checks that the first rejected request
ID is valid and nonincreasing. The client may finish earlier accepted
requests, then reports GOAWAY if further requests remain. A GOAWAY
that excludes an already issued request also terminates the batch.
There is no automatic fallback.

[conditional.run](conditional.omg) supports the
[ordered browser cache](../http3_browser/#share-a-connection-between-cache-misses).
The trusted policy can satisfy a slot without a request, or select one
coded GET with a cookie or a typed condition. The provider advances
stream IDs only on wire reads. It checks the next URL, polls for
control traffic and enforces a single deadline across the group.
All-fresh groups finish without fetching randomness or opening a socket.

For [response-driven groups](../http3_browser/#choose-another-group-while-the-connection-stays-open)
the same driver reuses its socket for up to 1024 direct GETs, submitted
in groups of at most eight. Each group gets full admission before its
first GET. Its first stream ID continues from the last completed stream.
After a callback the transport polls for queued control packets before
issuing a request. It closes on a backlog of 64 packets. The caller
supplies the decision type and its interpretation, keeping the transport
independent of the HTTP/1.1 and HTTP/2 provider.

## Dependent GETs

[dependent.omg](dependent.omg) is the trusted adapter for a page followed
by one group on its original connection. The browser policy accepts the
first response and supplies a discovery callback. Only after the
complete group passes browser checks does the adapter recheck every
request and cookie under the original grant. Stream zero is retired.
Each child has a new client stream ID, starting with 4. The same native
QUIC and QPACK state, UDP socket and deadline cover both stages.

No connection handle leaves the adapter. Every return after a successful
bind closes the socket. A failed group can follow an accepted document,
and a partial send never triggers a retry. Check the aggregate outcome
before inspecting child slots. See [the browser caller](../http3_browser/document.omg)
for the policy, parser and result contract.

## Authenticated binary requests

Use the [browser adapter](../http3_browser/#binary-transfers) to send
or receive a binary stream under an origin and method grant. The adapter
owns credential policy and filters response metadata. Its lower-level
`fetch.transfer` boundary accepts preselected cookies and raw authenticated
fields. For [decoded GETs](../http3_browser/#stream-a-decoded-get),
`fetch.download` drives the trusted decoder with 2048-byte encoded
windows and the active Linux monotonic deadline. It accepts no upload
or alternative port. Keep both boundaries private to trusted code. The existing batch
`upload` and `stream` APIs keep their pure producer and consumer contracts.

For a [same-origin event stream](../eventsource/#subscribe-from-an-http3-page)
use the browser adapter. Its trusted `fetch.events` entry accepts one
selected cookie header and a validated UTF-8 cursor. It cannot carry an
upload, an alternate port, a CORS grant or caller-defined fields. The
anonymous CORS stream and same-origin stream use the same header writer.

## Incremental delivery and cancellation

Use `stream::<State, Sink>` with the same arguments as batch, replacing
the output buffer with mutable application state. Implement
[delivery.Consumer](delivery.omg). See [Recorder](../../tests/http3/main.omg)
for a four-stream example. The caller supplies an aggregate capacity
through individual job limits totaling at most 16 MiB. No body buffer
of that size is needed. The client offers chunks of up to 16384 bytes
and the same final field block throughout each stream.

- Empty bytes announce one final response head. Nonempty bytes start
  at response.length. Bytes keep any content coding. Stream indexes
  are zero-based request indexes. Responses can interleave.
- Returning false at either point stops delivery for that index. The
  client shuts down the QUIC read side with H3_REQUEST_CANCELLED and
  continues processing siblings. The reported length includes a chunk
  presented at cancellation. A peer may already have sent more bytes.
- OK and CANCELLED publish per-request outcomes. Only a per-request OK
  confirms the final length and normal end. On any other batch outcome
  discard all tentative output, including delivered prefixes. Perform
  irreversible work only after confirmation. The callback runs outside
  native code with no services. A deadline cannot preempt a callback.

### Independent response deadlines

For streaming GETs use `stream_with_timeouts::<State, Sink>`. After the
outer timeout and before the callback state, pass one millisecond budget
per request. Each must be positive and at most the outer timeout.
An empty slice keeps the ordinary shared deadline. Invalid budget lists
are refused before binding UDP.

The [timer](deadlines.omg) starts for each response when quiche accepts
its request headers. Time spent waiting for stream credit counts against
the outer deadline. A response timer covers the full transfer and
continues across data callbacks. Callbacks run synchronously. The client
checks the timer at event and chunk boundaries and wakes a blocked
socket wait at the earliest active deadline.

An expired response stops receiving and reports TIMED_OUT for its slot.
Siblings can still finish. As with caller cancellation, check the slots
when the aggregate result is CANCELLED. Only use bodies from slots marked
OK. If the outer deadline expires, the aggregate result is TIMED_OUT
and the entire batch must be discarded.

The [nginx example](../../tests/http3_browser/deadlines.omg) lets a
slow response run for 500 ms and a short one for 300 ms under a single
three-second deadline. Both run together when possible. With a one-stream
peer the 300 ms budget starts after the slow stream releases credit.

## Sending request bodies

Use `upload::<Input, State, Reader, Sink>` for mixed GET, POST and PUT.
Pass the granted origin, an independent list of allowed methods by index,
the request list, an equally sized list of Upload values (method and
length), the interface and destination, trust bundle, deadline interval,
and separate mutable producer and consumer states. See
[uploading and rejected](../../tests/http3/main.omg). Never derive the
grants from untrusted input. Check any application path restrictions
before submission.

All indices must be authorized and all URLs must share the grant.
A GET with a nonzero length is refused. POST and PUT carry the exact
Content-Length, including zero. The total request data budget is 256 MiB.
Each call uses a fresh connection with no redirects, retries at the HTTP
layer, early data or Alt-Svc. Retrying a failure can duplicate side effects.

[Producer](delivery.omg) receives an index, the next byte offset for
that request and a window of 1 to 4096 bytes. Write the next prefix
and return its length, which may be shorter than the window. Returning
zero cancels the batch. Reporting more than the window fails it. Expect
no calls for empty bodies or before successful peer authentication.
[The sender](upload.omg) checks writable capacity before requesting
bytes, preserves partially accepted data and visits each stream once per
transport pass. There are at most eight pending windows and 524288
transport iterations. The deadline and iteration limit can end very
small or slow writes early.

Response delivery uses the same consumer contract as `stream`. Reject a
premature final response before delivering its headers if the request
body has not been fully accepted by quiche. A producer cancellation
returns CANCELLED without individual completions. Treat these as unknown.
Only publish completed responses, and on transport failure discard all
tentative response output. The producer may already have been read.

The isolated peer check uses 16 KiB connection and 8 KiB stream credit,
then verifies window updates. [An independent check](../../tests/http3/upload.awk)
compares each byte in ngtcp2's decoded body logs for a 1,048,583-byte POST
and a 65,539-byte PUT sharing one connection with GET and empty POST.
Other peers test wrong identity, packet loss, early final response,
oversized output and cancellation. The fixture uses synthetic data only.
Do not enable request dumps for real application secrets.

## Independent test

Use Rust 1.88 or newer, a C/C++ toolchain, CMake, libclang, OpenSSL 3.5,
the system CA bundle, gtlsserver from ngtcp2-server and the independent
[WebSocket peer](../../tests/http3/websocket/) packages python3-aioquic and
python3-wsproto. From Network,
prepare a private build of the exact C ABI. The upstream crate includes
a locked dependency graph.

```sh
mkdir -p build/quiche
curl --fail --location https://static.crates.io/crates/quiche/quiche-0.30.2.crate -o build/quiche/source.crate
echo '33a0ad317bb10dfd300574a429f47c9b8e887fe26912721d86b0e0affe31b488  build/quiche/source.crate' | sha256sum -c - &&
  tar -xf build/quiche/source.crate -C build/quiche
(cd build/quiche/quiche-0.30.2 && cargo build --release --features ffi --locked --lib)
LD_LIBRARY_PATH="$PWD/build/quiche/quiche-0.30.2/target/release" make -f tests/http3/Makefile
make check-protocols/http
```

Enable both IP families on loopback. The fixture creates a temporary CA and leaf on loopback. Port 35443
checks exact HTML, 404, wrong origin, name mismatch, missing trust, a
32768-byte exact fit, one-byte overflow and a 1048584-byte transfer
across both initial windows. Port 35444 drops every inbound datagram
to exercise the 150 ms deadline. Port 35445 presents an expired leaf.
An eight-stream IPv4 batch mixes a large response, HTML, 404 and full
buffers. Three requests share an IPv6 connection. Further tests check
a mixed-origin batch, output space, a ninth request and a one-byte
per-stream overflow. The peer must record STOP_SENDING on stream 0
after a data slice and stream 8 after a response head, both with error
0x10c. The other two responses finish, including a transfer over 1 MiB. Check the IPv6 response metadata against the
server's explicit MIME map and file sizes. A short Block slice is refused
before contact. A late body overflow leaves both Blocks untouched.

The upload peer at 127.0.0.1:35446 admits two concurrent streams for four
requests. The test verifies new MAX_STREAMS credit, the four methods and
the exact decoded upload bytes. Two peers on 127.0.0.2 complete the
handshake but permit zero streams (35446) or only one byte of initial
request stream data (35447). Both must reach the deadline without an
HTTP request or producer call. The whole test has an external timeout.

## Same-host Alt-Svc

[The live example](../../tests/alt_svc/main.omg) learns a same-host
HTTP/3 advertisement from a completed TLS exchange with nginx.
Pass the [policy entry](../../clients/alt_svc/), partition ID, current
monotonic second and separately granted UDP port after the origin in
`batch_via`. The remaining arguments match `batch_with_headers`.
Only the UDP port changes. The server name and certificate checks still
use the original DNS name. Each request keeps the original authority
and adds Alt-Used with the selected host and port. The advertisement
must be fresh at dispatch. There is no mid-call revocation or automatic
retry. Reauthorize each new batch.

The HTTP/3 lab also runs `make -f tests/alt_svc/Makefile` with
nginx, libsoup 3.6 and glib-networking installed. HTTPS on localhost
port 35446 advertises port 35447. The ngtcp2 peer verifies one GET,
the original authority, path and Alt-Used after a port mismatch,
expired hint and wrong trust store all fail.

## Shared QUIC provider

[DNS over QUIC](../doq/) uses [dns.omg](dns.omg) alongside the HTTP/3
driver. The two adapters share [quic.omg](quic.omg) and the private
quiche ABI so no native connection handle crosses a package boundary.
Each connection offers only its selected ALPN. DNS opens no HTTP control
streams and accepts no server-initiated streams.

## Recover from a changed NAT mapping

The client keeps its granted peer, source address and socket. A NAT can
still change the source port seen by a server. The [loopback test](../../tests/http3/rebinding/)
forwards the connection from a new port after 65,536 bytes of server
datagrams. ngtcp2 sees one GET, validates the new path and completes
the same stream. Both IP families delivered all 1,048,584 expected bytes.
Dropping replies on the replacement path instead produced TIMED_OUT
with zero response length and status. Discard any bytes already in
the caller's buffer after failure. This test covers passive rebinding.
The basic fetch calls keep their original local socket.

## Change the source of a second request

Use [handoff.exchange](handoff.omg) when the caller explicitly authorizes
two anonymous GETs on one connection and a change of local endpoint.
Give the canonical HTTPS origin, two Requests, both local addresses,
one fixed peer, trust file, timeout in milliseconds and a body buffer.
Choose numeric addresses in one family. Passing the same source twice
requests a new port. Changing address links both local identities to
the peer. Grant this only within one privacy partition.

Both URLs, addresses and body ranges must pass before the first bind.
Stream 0 and stream 4 write at offsets zero and the first request's
**capacity**, respectively. The sum of capacities must fit the supplied
buffer of at most 16 MiB. First and second are distinct grants. A valid
HTTP error or redirect on stream 0 still allows the second GET. Neither
request is replayed. There is no credential handling or automatic retry.

Check the returned Phase and outcome. A failure at Admission means
neither request was made. Permission, Confirmation and Validation happen
after a successful first exchange. At Resumed, the second request may
have reached the server. Keep a successful first response on a later
failure and discard any unsuccessful body. A zero response outcome
means no completed result. Ports report binds, including on failure.
The numbered fields and cases in Result support external serialization.

[Validation](validation.omg) checks peer permission and waits within
the original deadline for confirmation and a spare connection ID. A
completed, collected stream 0 gives evidence of a 1-RTT acknowledgement
in this provider version. There is no early data. The client supplies
a fresh source ID, probes the exact pair and activates only the
validated path using the same destination ID sequence as the probe.
All sends after probing use the path-specific provider API. Both sockets
close even if the path fails. The confirmation and probe waits also have
finite iteration limits. The [independent fixture](../../tests/http3/handoff/)
covers loss and refusal. This does not migrate a running upload or
permit a change of server address.

The [provider declarations](paths.omg) target Linux x86-64 quiche
0.30.2. Its Rust transport parameter record lacks `repr(C)`. The
migration flag can follow the last two counters in the compiled library
despite appearing before them in the C header. The check requires a
one-byte write clearing a prefilled true flag, verified twice with
different adjacent bytes. An unrecognized layout or a wider write
refuses the change. Revalidate the ABI, stream collection and both
permission outcomes before changing the provider.

## Move a running response

Use [handoff.during_response](handoff.omg) only if the second URL is
also authorized on the **original** path. Supply the same arguments as
`exchange` with a minimum body prefix in bytes before the output buffer.
Choose a positive value smaller than the second capacity. Use the
`exchange` entry point if the second GET must wait for the new path.

The client confirms the first GET, checks migration permission and sends
the second GET once on the original connection. It starts validation at
the first processing boundary with at least the requested prefix in
the second buffer. The prefix may exceed the threshold, for example
when one datagram fills an earlier gap. If the response finishes first,
the operation refuses migration and never binds the second socket.
During validation the client services both sockets in bounded turns.
It continues the same request on the validated path with its original
deadline, body cursor and HTTP/3 stream ID. Late packets on the old
path can require retransmission by QUIC. No HTTP range request is made.

`Transfer` field 1 contains the ordinary Result. Field 2 records bytes
buffered on stream 4 when the prefix step stopped. The Initial phase
includes receiving that prefix. A nonzero prefix alone proves neither
a successful path change nor delivery of a complete body. Require
outcome OK, phase Complete and both response outcomes OK before using
both results together. Check the status codes independently. On any
failure discard the second body. This API covers one source change on
a bounded anonymous download. It provides no identity continuity across
server changes or automatic response to a lost interface.
