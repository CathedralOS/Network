# Authorized HTTPS on Linux x86-64

Start at [fetch.omg](fetch.omg) for the public calls and
[model.omg](model.omg) for their data. [Request checks](request.omg)
and [header handling](headers.omg) are shared. Follow one execution path
from the caller to its cleanup.

- `get`, `exchange`, `conditional_to`, `dispatch`, `dispatch_to` and `proxy_get` converge at
  `route`, then [buffered.omg](buffered.omg) owns the send, bounded read
  and release. [CORS](../cors/) uses `dispatch_to` to bind OPTIONS and
  GET to one explicit peer. A pinned destination excludes a proxy.
- `batch` enters [batch.omg](batch.omg). A shared deadline cancels jobs.
  Each pending completion must be finished before its queue is freed.
- `stream`, `upload` and the policy adapters enter
  [exchange.omg](streaming/exchange.omg), which brackets consumer calls
  with start and end in [transfer.omg](streaming/transfer.omg). Follow
  [operation.omg](streaming/operation.omg) for deadlines and completion.

All three paths use [decoding.omg](decoding.omg) for framing and decoding.

[provider.omg](provider.omg) holds the native contracts and callbacks
bound by [build.omg](build.omg). Disposal drains outstanding close work
before releasing a private context.

This optional Omega package delegates HTTP/1.1, HTTP/2, HPACK, ALPN,
TLS and content decoding to libsoup 3, GIO, libbrotlidec and libzstd. It stays
outside the portable wire packages. Install libsoup 3.6, glib-networking,
libbrotlidec.so.1, libzstd.so.1, the system CA bundle and glibc. Keep these libraries
updated. Native bindings and dynamically loaded GIO modules run with process privileges.
The caller trusts the host, environment, resolver and TLS implementation.
See [the application build](../../tests/https/build.omg) for the explicit
network, filesystem and foreign execution services.

Pass `get` the independently granted canonical HTTPS origin, the requested
canonical origin, an absolute path with optional query, a trusted CA file
path, an I/O timeout in seconds (1–300) and a mutable body slice.

- Use normalized ASCII origins including any non-default port and no trailing
  slash. This boundary checks exact equality and rejects syntax that could
  replace the authority. It expects the caller to parse and validate URLs.
  Never derive the grant or trust file from untrusted content. An origin
  grant does not restrict resolved IP ranges or protect against DNS rebinding.
- An empty trust path selects system trust. An absolute PEM bundle replaces
  system trust for the call. No certificate exception callback is installed.
  The direct GET resolves names on the host. No proxy, cookie jar, client
  credentials or automatic redirects. Authorize each new origin separately.
- Only OK permits reading the first `length` body bytes. Treat all data as
  untrusted. On failure discard the entire buffer, which may contain a partial
  response. Check HTTP status and content type separately. A redirect is
  returned as a response. Location and Content-Type expose one value each,
  up to 2048 bytes. Do not use this API for duplicate-sensitive header policy.
- HTTP version values 0, 1 and 2 represent 1.0, 1.1 and 2. TLS version uses
  GTlsProtocolVersion. REFUSED is a local argument or grant error. FAILED
  includes connection and handshake failures. TRUST_FAILED indicates a
  trust-store or post-handshake check failed. LIMIT includes overflow
  after decoding. UNAVAILABLE includes provider setup failures.

One blocking session per GET, with a 2 KiB read window and an exact-fit EOF
probe. The timeout covers provider socket I/O, not total request duration.
This profile has no pool, cancellation, streaming consumer callback, browser
cache or CORS policy. Bound and supervise it externally for trusted fixture use.

## Shared response decoding

All entry points in this package request `gzip, deflate, br, zstd`. They
disable libsoup's automatic content decoder to avoid handing a consumer
raw bytes when a declared coding fails. The same private Decoder drives
synchronous GET, CORS and navigation exchange, CONNECT, concurrent jobs
and typed streaming. It accepts no Content-Encoding header or a single
header naming one supported coding. Bodyless 204 and 304 responses skip
decoder initialization because their fields can describe a representation
without a payload.

| Coding | Provider and accepted input |
| --- | --- |
| gzip | GIO with a single complete gzip member |
| deflate | GIO with the RFC 1950 zlib wrapper around DEFLATE |
| br | libbrotlidec with the standard Brotli window limit |
| zstd | libzstd with one standard frame and an 8 MiB maximum window |

Treat BAD_ENCODING as a terminal failure. Examples include repeated
headers, stacked or unsupported codings, raw DEFLATE, decoder errors,
truncation and trailing data after completion. Brotli does not carry a
payload checksum. Decoding alone cannot guarantee data integrity.

[Zstandard](zstandard.omg) checks the [frame header](../../protocols/http/zstd.omg)
before the provider can release output. An excessive window returns LIMIT.
The provider verifies checksums when present. No external dictionary,
skippable frame or second frame is accepted. The shared request constant
`BROWSER_ENCODINGS` now occupies 23 bytes. Compare its slice for cache
variants, and invalidate entries selected by the previous 17-byte value.

Each decoder reads at most 2048 encoded bytes per operation and drains
pending output before requesting more. Brotli retains a provider-owned
GBytes and one native 2048-byte output window. Each consumer slice is
copied out before the provider advances. Release the decoder and buffers
on completion, refusal, cancellation or timeout. Providers allocate
additional history and workspace. In particular a standard Brotli window
can approach 16 MiB per active job.

Buffered calls and batch jobs cap encoded data at 64 MiB per response.
Decoded data must fit the caller's buffer and the 256 MiB ceiling.
Batch jobs retain the smaller 64 KiB per-job output budget. Only OK
publishes a buffered length. Raw fields describe the encoded message.
Never interpret its Content-Length as the decoded size. See the
[streaming contract](#streaming-a-response) for caller-set limits.

The [bounded representation adapter](representation.omg) applies this
decoder to complete provider-validated input, including [HTTP/3 browser
responses](../http3_browser/#content-decoding). Supply final ordinary
fields and a body of at most 65536 encoded bytes. The destination holds
at most 65536 decoded bytes. Its contents are usable only on OK. This
entry point performs no network access and consumes no transport handles.

## Independent peers

Run `make -f tests/https/Makefile` from the repository root with nghttpd
(nghttp2-server), OpenSSL 3 and gzip on PATH. The target creates a temporary
CA and two leaves, binds loopback ports 30443–30445 and removes the keys
and peers at exit. It checks HTTP/2 negotiation, expected HTML, exact
capacity and overflow, missing trust, wrong certificate name, grant mismatch,
invalid request target, a non-followed HTTP/1.1 redirect and gzip decoding.

## Concurrent same-origin requests

`batch(grant, origin, trust_file, timeout_ms, jobs)` runs up to eight
independent GET requests on a fresh shared SoupSession. Supply one to eight
zeroed Job slots. Set each path prefix and size (1–4096 bytes), for example
`/style.css`. Use the same canonical origin and trust rules as for get.
The caller waits for the batch. The provider schedules sends and body reads
asynchronously and can multiplex requests on HTTP/2.

The batch status reports setup. Ignore all slots unless this is OK. Check
each response.outcome independently. Only OK makes the first response.length
decoded bytes in job.bytes available. LIMIT means the 64 KiB per-job body
or header budget was exceeded. A refused path does not fail sibling jobs.
Connection IDs are provider observations scoped to the session. They do
not identify origins. No cookies or cached entries cross batches.

A private GLib context owns dispatch. A common one-shot timer (1–300000 ms)
cancels outstanding operations via GCancellable. Jobs already completed
retain their results. Remaining completions drain before the session
is released and report CANCELLED. The timer starts after provider setup
and trust bundle loading. It depends on the event loop and host callbacks
making progress and cannot enforce a process-level deadline. Each pending
operation has one GLib queue holding at most one retained result. Callbacks
hold no borrowed Omega storage. Each body read requests at most 2048 bytes.

The HTTPS suite checks two successful HTTP/2 jobs on one connection, a
65537-byte overflow and an invalid path in one group. An independent
HTTP/1.1 peer stalls on a named pipe to test cancellation. A verbose
nghttpd run on Linux showed streams 1, 3 and 5 on one connection.

### Per-job policy

`batch_with_policy` adds a mutable slice of JobPolicy records to the
batch arguments. Supply one per job. The trusted caller may send a
selected Cookie value of up to 4096 printable ASCII bytes using
`cookie[..cookie_length]`. An empty value omits the field. Select
`max_encoded` up to 64 MiB and `max_decoded` up to 64 KiB. Each zero
limit permits only an empty body at that stage. The provider checks all
policies before submission. Invalid paths still fail individually.

Read `response_fields` only on a successful job and batch. They can
contain credentials. Never expose them to page scripts. The original
`batch` uses no cookies and the maximum budgets. For same-origin
browser work, [navigation](../navigation/) selects credentials, applies
response cookies and checks the full list before contact.

## Scheduling individual GET requests

[scheduled.run](scheduled.omg) adds cooperative progress reporting and
one cancellation token per request. Use a private observer and state,
the exact origin and route grants, the immutable trust path, a total
timeout, one millisecond budget per job, Job and JobPolicy slices.
All lengths must agree, with one to eight jobs. Each budget is positive
and at most the total timeout of 1–300000 ms. All paths and policy
fields are checked before any submission. Grant ClockObservation in
addition to the batch services.

- The synchronous `Observer.poll` receives a zero-based index and a
  Progress snapshot. It sees no request bytes, headers or native handles.
  READY runs once before submission. Returning false declines that
  request without opening it. ACTIVE reports progress after submission
  and permits cancellation even while waiting for headers. A late
  cancellation cannot undo a request already sent to the server.
- FINISHED runs once per accepted batch slot, including those declined
  at READY. Its return value is ignored. `submitted` marks submission to
  the provider. `decoded` is a progress counter and may include a
  discarded prefix. Only a successful job publishes a readable body.
  Cancellation and an independent HTTP 421 refusal yield CANCELLED.
  Expiry yields TOTAL_TIMEOUT. Siblings retain independent outcomes.
- Deadlines share the monotonic start immediately before provider setup.
  Dispatch waits on a private context. A 10 ms source wakes it during
  stalled I/O. ACTIVE runs on status or decoded count changes and about
  every 50 ms during a stall. This is cooperative scheduling. Callbacks
  and host I/O must be bounded. Neither setup nor a callback is preempted.
  Completions drain even after cancellation before any handle is released.

For browser applications see [scheduled resources](../navigation/#scheduled-resources).
The [loopback fixture](../../tests/scheduled/) records five concurrent
requests on one pinned HTTP/2 connection and rejects a sixth before
submission.

## Ordered transport pool

Use [navigation.pages](../navigation/#ordered-pages) when a later request
depends on the response cookies of an earlier one. The lower-level
`fetch.sequence` accepts a trusted [Driver](pool.omg) over caller-owned
State and Slot types. It runs one to eight GETs with a single canonical
HTTPS origin, independent origin grant, immutable CA selection and
1–300000 ms total budget.

- `prepare` fills a fresh Job and JobPolicy. Return false to stop before
  that GET. The provider validates the path, cookie and byte limits.
- `complete` runs only for a successful exchange and receives the job,
  fields and current wall-clock seconds. Return false to stop before the
  next request. HTTP status, credentials, redirect and application
  decisions belong to the driver.
- Callbacks are synchronous and run outside the native callback boundary.
  They may reach ForeignCodeExecution so trusted policy can consult IDNA
  and the public suffix provider. Never install a controller supplied by
  page content. ClockObservation is required. The monotonic deadline
  spans all exchanges. It cannot preempt slow callbacks or native setup.

The [batch lifetime](batch.omg) owns all session, timer and cancellation
handles. It drains pending completions before disposal on every exit.
A single SoupSession can reuse an HTTP/1.1 or HTTP/2 connection but the
server can close it and the provider can reconnect. The next call always
starts a fresh pool. No public value retains a live transport handle.
A callback refusal yields CANCELLED. A deadline yields TOTAL_TIMEOUT.
Transport failures stop the sequence. Earlier writes to state persist.

When the caller chooses another group after seeing responses, use
[browser.serve](../navigation/#request-more-pages-after-a-response).
[rounds.serve](rounds.omg) keeps the same group alive across refills.
The driver owns per-request policy, Admission checks a complete group
and Next supplies data only between groups. All three are statically
selected by the trusted application.

For a document followed by a concurrent resource batch, use
[document.load](../navigation/#discover-resources-while-the-page-connection-is-open).
The underlying [dependent.load](dependent.omg) accepts trusted policy
code for the document and child admission. It checks the grant and
origin, passes only data to discovery and releases the pool on every exit.
An OK batch can contain failed requests. Check individual job results.

### Ordered conditional reads

Use [cache_pool.resources](../navigation/#share-a-connection-between-cache-misses)
for browser policy. Its lower-level [conditional.run](conditional.omg)
accepts a pinned destination and a single authorized canonical origin.
The trusted driver checks one slot at a time. It can supply a local
answer or select a GET with a cookie header or one typed validator.
Only a completed transfer calls `complete`. The callback receives the
actual request headers in `sent_fields`, with response fields in
`policies[0].response_fields`. Return false from either callback to
stop the group. The total timeout covers up to eight slots and cannot
exceed five seconds. Every session is released before return.

## Pin a pool to one numeric peer

Use `fetch.batch_to` or `fetch.sequence_to` with an additional first
argument of type [pinning.Destination](pinning.omg). The remaining
arguments are those of `batch_with_policy` or `sequence`. The original
entries select System, which leaves address resolution to the host.

For Pinned, provide one [Candidate](../../clients/racing/) with a
current grant, an unscoped IPv4 or IPv6 address and the origin port.
The origin must be canonical HTTPS with a DNS hostname. The trusted
caller authorizes the exact hostname and endpoint together. Keep the
grant and trust configuration valid throughout the call.

A pinned SoupSession uses a construct-only numeric remote connectable.
Construction checks that the session retained that exact object.
All retries and new connections made by this pool remain pinned.
No system DNS, proxy or other peer is selected for the origin. If
pin setup fails, the call fails without retrying in System mode.

libsoup 3.6.5 initially uses the remote connectable as the TLS identity.
The pinned message handler assigns a GNetworkAddress for the original
URI at the TLS-handshaking event, before GIO starts the handshake.
It checks the identity again on completion. The existing TLS session
isolation guard remains active. Test this ordering, SNI and certificate
handling again before changing providers. The supported host profile
uses Debian 13's GLib networking GnuTLS backend.

See [the browser integration](../navigation/#choose-a-pool-endpoint)
and [the isolated fixture](../../tests/pinned_pool/).

## Cookie and cache integration

`exchange` accepts the same first five inputs as get, then a selected
Cookie field value, a conditional validator, a boolean selecting
If-None-Match (true) or If-Modified-Since (false), a mutable Fields and a
mutable body. Empty inputs omit their respective fields. Supply printable
ASCII only, at most 4096 bytes for Cookie and 256 for the validator. Use
a trusted policy engine to select fresh values for each destination, site
and credentials mode, including after a redirect. Do not log the blocks.

`conditional_to` takes the destination before the origin grants and
an encoded byte limit after the validator selector. The ceiling is
64 MiB. The body slice bounds the decoded bytes independently. See
[the browser entry point](../navigation/#cache-one-pinned-page) for
route checks before reusing a validator or body.

On OK, fields.request and fields.response preserve individual field values
exposed by the provider, including separate Set-Cookie lines. Use fields
through count and bytes through length. Each field occupies
`[start..name_end]` and `[value_start..end]` (half-open) in a block of
CRLF-terminated lines. These are provider-normalized values, not the
original compressed HTTP/2 representation. The synchronous APIs enforce
64 fields per block, 16 KiB per block, 2048 bytes per name and 4096 per
value, in addition to the special Location and Content-Type limits.
On refusal or failure discard all fields and body bytes, including
previously written prefixes. Batch jobs have separate metadata limits.

## Typed cross-origin transport

`dispatch` is the low-level operation behind `exchange` and the
[hosted CORS client](../cors). Its Cross record adds fixed Origin,
Accept, Accept-Language and X-Requested-With fields to GET. A preflight
record selects OPTIONS, requires an Origin, supplies
Access-Control-Request-Method GET and optional preflight names, and
refuses cookies, validators and author fields. It cannot select any other
method. This is a trusted transport primitive. The CORS client enforces
the browser policy, origin derivation and independent OPTIONS permission.
The raw `stream_anonymous` operation binds these request fields to a
pinned peer and omits credentials. Its consumer sees unfiltered metadata.
Use the [streaming CORS entry](../cors/#streaming-anonymous-responses)
for browser delivery. Keep both transport operations private.

Only the anonymous streaming GET accepts the fixed Range and optional
If-Range fields. It requests identity coding. Use the
[interval adapter](../cors/#read-one-interval) to authorize each range,
check preflight, validate the returned interval and enforce the byte count.

The separate `stream_anonymous_put` primitive takes independent PUT
and OPTIONS permissions. It sends either OPTIONS with the PUT request
method and `content-type` field name, or a bounded binary PUT.
Only the [trusted CORS adapter](../cors/#send-one-binary-put) should
sequence those calls, inspect the preflight and filter the response.

## Explicit HTTP CONNECT proxy

For an HTTPS proxy with a dedicated credential and a separate TLS
session to the origin, use [routed HTTPS](../routed_https/#authenticated-https-proxy).

Use `fetch.proxy_get` for one HTTPS GET through an explicitly selected
HTTP proxy. The first four arguments are the independent proxy grant,
requested proxy origin, independent target grant and requested HTTPS
origin. Follow with the path, trust file, timeout and output buffer as
for `get`. Both grants must match their corresponding origins byte for
byte. Obtain them from trusted browser or service policy, never from
page content. Grant the proxy authority to open that destination tunnel
only if the caller permits disclosing the host and port to that proxy.

Both origins must be in [canonical form](../../protocols/url), including
a nondefault port and no path, credentials, query, fragment or trailing
slash. Use an HTTP IPv4 or bracketed IPv6 literal for the proxy. This
avoids implicit proxy-name resolution. Use the target's own HTTPS origin
for the URL and target certificate check. The proxy is responsible for
forwarding the CONNECT tunnel and resolving named destinations. Enforce
any destination-address restrictions at the proxy or network boundary.

The provider installs one explicit GSimpleProxyResolver with no bypass
list and checks the selected resolver before sending. There is no PAC,
ambient selection, direct retry, proxy authentication or automatic
redirect. The CONNECT exchange itself is plaintext. Inside the tunnel,
TLS authenticates the requested destination. REFUSED covers invalid or
ungranted choices. UNAVAILABLE includes failure to create the resolver.
Proxy refusals, transport errors and certificate failures can all surface
as FAILED when no stream is returned. Expose body data only for OK.
Use [connect.sequence](connect.omg) for up to eight ordered GETs on
one tunnel. Give it the same independent grants and the [pool
driver](pool.omg), timeout and slots from `fetch.sequence`. The
[batch](batch.omg) holds the CONNECT replay guard until shutdown.
It permits one CONNECT. An explicit connection close stops the
remaining sequence before the next request. If the link disappears
without notice, libsoup may open another socket to the proxy. The
guard refuses to start a second tunnel. Earlier accepted pages and
their cookie updates remain visible. Check both sequence and per-page
outcomes. Use a fresh call for a new user-authorized navigation.

Other HTTP entry points remain direct.

### Local verification

[dependent.tunneled](dependent.omg) keeps that guard active across
document discovery and one preflighted group of up to eight children.
It drains each child before starting the next. On libsoup 3.6.5 the
fixture negotiated HTTP/1.1 inside CONNECT even with HTTP/2 enabled
at the origin. Direct document loads still submit children concurrently.
See [proxy.document](../navigation/proxy.omg) for the browser profile.

Run `make -f tests/proxy/Makefile` with nginx, tinyproxy, OpenSSL 3,
libsoup 3 and GIO. The optional `trace` target also requires strace.
Use absolute `NGINX_BIN` and `TINYPROXY` overrides for other binary
locations. The [retry fixture](../../tests/http_retry/) also needs
socat. It verifies a single CONNECT on a persistent connection after
421 and 407 responses. Set `SOCAT` to override the executable.

The [fixture](../../tests/proxy/main.omg) permits tinyproxy on 127.0.0.1
port 30660 and keeps 30664 absent. Loopback nginx serves the destination
on 127.0.0.2 ports 30661–30663. A temporary CA signs one certificate for
the target and one for the proxy IP. The second cannot authenticate the
target. The test checks origin and proxy grants, malformed proxy choices,
denied CONNECT ports, missing proxy, unknown CA, wrong identity,
non-followed redirect and a tunneled GET. The [ordered pages](../../tests/proxy/pages.omg) also check private
cookie delivery, omission, two pages sharing a tunnel, foreign tail
refusal, proxy changes, redirect stop, explicit close and revocation.
The logs agree on nine CONNECT requests and seven authorized GETs.
The trace target checks that every client network connection, including
one attempt to the absent proxy, went only to a selected proxy endpoint.
It counts closures and checks for plaintext Cookie or Authorization fields.
Use this syscall tracing only with synthetic credentials.

## Retry and challenge handling

The [provider guard](../tls_guard/#preventing-an-automatic-second-request)
blocks libsoup's automatic replay on HTTP 421, including POST and PUT.
Treat the resulting failure as a possibly completed write. A batch can
cancel other jobs sharing its token. No ambient HTTP authentication
is attempted. Ordinary 401 and 407 response bodies consume the same
byte budgets as other responses.

## Streaming a response

`fetch.stream::<State, Sink>` is a blocking, single-request service for
trusted callers. See [the runnable consumer](../../tests/streaming/main.omg)
and its [authority declarations](../../tests/streaming/build.omg), including
ClockObservation. Supply arguments in this order.

1. Independently granted HTTPS origin and method, requested canonical
   HTTPS origin, path with optional query, trusted CA file or empty slice.
2. A Transfer with the requested method, media, timeouts and budgets.
3. The request payload and a mutable reference to the consumer's own State.

Ordinary GET uses media zero and an empty payload. EVENT_STREAM GET
uses the payload as an optional UTF-8 Last-Event-ID of at most 1024
bytes. It sends no request body and fixes Accept to text/event-stream
and Cache-Control to no-cache. The caller must authorize the ID for this
exact URL. Prefer [the EventSource adapter](../eventsource/) for resume
IDs, event delivery and retry policy.

`stream_with` takes separate mutable application and adapter state and a
static Handler with the same delivery rules as Consumer. This lets the
adapter parse input and forward typed callbacks without giving the
application access to transport state.

For a specific numeric endpoint, use `stream_to`, `stream_with_route`,
`observe_to` or `upload_to`. These add a [Destination](pinning.omg) as
the leading argument. A Pinned endpoint needs an independent nonzero
grant identifier and the authorized origin port. Recheck that grant
before every call. The numeric address controls socket contact only.
TLS, SNI and HTTP retain the origin hostname. There is no fallback to
system resolution or other addresses. See the [pinned peer](../../tests/eventsource/routed.omg).

The trusted `stream_exchange` adapter adds a policy-selected Cookie
field and sets Origin on writes from the authorized HTTPS origin.
It accepts only ordinary GET and BINARY, TEXT or JSON writes. Keep the
adapter private to the [browser policy](../navigation/#authenticated-streaming-requests).
The `stream_channels` variant passes static `Generate` and `Publish`
machines through the same HTTP checks. A pure policy handler must accept
the response before the publisher can see status, Content-Type and decoded
bytes. Only the policy handler receives raw response fields. Applications can
use [navigation transfer](../navigation/stream.omg) for filtered metadata.
The separate `stream_events` adapter accepts an EVENT_STREAM GET, a
policy-selected cookie and a resume ID. It returns the complete bounded
response fields to [the EventSource owner](../eventsource/browser.omg).
Keep these policy adapters private. Other streaming APIs send no cookies.

POST and PUT accept up to 65,536
bytes, including an empty body, with BINARY (`application/octet-stream`),
TEXT (`text/plain`) or JSON (`application/json`). The caller is responsible
for encoding and validating the payload. POST also supports DNS_MESSAGE
with 12–65,535 bytes, fixed Accept and Content-Type of
`application/dns-message` and Cache-Control set to no-store.
DNS_REVALIDATE differs only in sending no-cache for the explicit
private answer cache. Use
[the encrypted resolver](../doh/) for DNS transaction matching and
peer policy. A private immutable copy backs
the upload. The service sends no caller-supplied arbitrary fields. It
uses direct HTTPS, no shared credentials and no automatic redirects.
Authorize the method separately even on the same origin. A redirect
requires a new policy decision including whether the method and body
may be sent again. Failure, cancellation or timeout cannot undo a write.

### Observing a transfer

`fetch.observe` accepts the same arguments and consumer as `stream`,
followed by a mutable `fetch.Timing` output. It opts in to libsoup metrics
for one request within the same private context, grants and deadlines.
No header values, addresses, URLs, credentials or payloads enter the
report. The caller owns the report and any authorization to share it.
Timings and lengths can identify traffic even without payloads.

- Each call replaces the prior report, including on refusal.
  `available` means the provider supplied a metrics object. `complete`
  means the caller received an OK transfer outcome. Other reports can
  contain partial observations. Inspect HTTP status separately.
- Timestamps are monotonic microseconds. Treat a zero endpoint or reversed
  interval as unavailable. DNS may be absent for numeric addresses.
  Connect includes TLS, and response start includes informational replies.
  Response end can depend on input stream closure. Do not compare absolute
  readings between hosts or assume each interval excludes application work.
- Byte counts are libsoup's request and response header and body counters.
  They can include HTTP framing and exclude TLS, socket retransmissions
  and link overhead. Use `response.length` for decoded delivery. In
  particular an HTTP/2 DATA frame costs more than its payload.
- The [peer suite](../../tests/streaming/) verifies a compressed HTTP/1.1
  response and an uncompressed HTTP/2 response with equal decoded sizes,
  checks timing order on both and covers consumer cancellation followed
  by grant refusal with the same output.

### Incremental upload

Call `fetch.upload::<Input, State, Reader, Sink>` with the same grant,
request, trust and Transfer parameters as `stream`. Replace the payload
with a byte count from 1 to 268,435,456 and a mutable Input. Pass the
mutable response State last. Use POST or PUT with BINARY, TEXT or JSON.
Use the slice API for empty bodies and DNS.

Implement [Producer](streaming/source.omg) on the request side. The
synchronous `produce` call receives the next offset and a mutable window
of up to 8192 bytes. Write the next prefix and return its length. A short
prefix advances the offset. Zero cancels the upload. An oversized count
returns LIMIT. The producer runs only after grant and bounds checks.
It may prepare bytes locally before the handshake completes. A call
does not indicate delivery. Keep producer work bounded, since the
deadline cannot preempt application code. The header deadline includes
the upload. A cancellation or error may leave a partial write on the
server. Never replay a write automatically.

The private GLib context watches a local socket pair for writable space
and feeds a buffered GIO input stream. The application retains ownership
of both states. No native callback retains their addresses. This costs a
kernel socket buffer, GIO worker resources and a fixed Omega window.
A short local send fails the operation. A response before local input
is complete also fails. Both cancellation and timeout drain the pending
send before freeing its queue.

The streaming suite checks a 1,048,583-byte nginx WebDAV PUT by SHA-256
and a byte-for-byte nghttpd HTTP/2 POST echo. Both bodies repeat octets
0 through 250, ending with a seven-byte producer window. A stopped
loopback peer must trigger HEADER_TIMEOUT while the producer has supplied
at most 1 MiB of a declared 256 MiB. The fixture covers grant and size
refusal before the producer runs, cancellation on call four, and a
producer returning more than its window.

### Delivery contract

Implement `Consumer<State>` with a pure, nonblocking `receive` machine.
Its arguments are the mutable State, a borrowed Response, the borrowed
response Block and a borrowed slice. The first call has an empty slice.
Check the status and raw response fields here. Later calls deliver
1–2048 decoded bytes each. No further application read starts until the
consumer returns. Returning false at either stage yields CANCELLED and
ends delivery. No native pointer is passed to the consumer. The GIO
callbacks retain only provider-owned objects.

During delivery `response.outcome` is zero and `response.length` gives
the current decoded offset. On return, length counts all bytes offered,
including the final slice on cancellation. Only a final OK signals a
complete response. Stage any effects that require integrity until that
point. For example, a failed gzip checksum can follow decoded output.
OK includes HTTP errors and redirects, so check status independently.
Treat the entire block as privileged. This service does not apply CORS,
cookie selection, cache, origin-to-IP policy or browser header filtering.
Keep it behind a trusted caller that handles those decisions.

### Limits and error handling

- Set `max_encoded` from zero through 64 MiB for response bytes after
  HTTP framing and `max_decoded` from zero through 256 MiB for consumer
  output. The first over-budget read or decoded slice yields LIMIT before
  that slice reaches the consumer. A read can inspect up to 2048 excess
  bytes. The 16 KiB, 64-field Block budget and provider buffers are
  separate. Total memory in native libraries depends on those libraries.
- The [shared decoder](#shared-response-decoding) handles the body.
  The Block retains original response fields including
  encoded Content-Length. The service checks a declared length against
  encoded bytes except for bodyless 204 and 304 responses.
- HTTP/1.1 chunk framing and HTTP/2 are handled by libsoup. A short
  fixed-length body or incomplete chunk can yield FAILED. This service
  cannot audit raw framing. For example, libsoup 3.6.5 accepted a nonhex
  chunk size as an end marker in a local fixture. Use the [portable wire
  parser](../../protocols/http/) for independent byte-level analysis.
- All three timeouts are 1–300000 ms. HEADER_TIMEOUT covers sending
  through receipt of the head. IDLE_TIMEOUT limits each encoded body
  read. TOTAL_TIMEOUT covers both phases, decoding and consumer time.
  The total clock starts after session and trust setup. Each operation
  uses the earlier deadline. On expiry its GCancellable fires. While
  waiting for headers the [deadline handler](streaming/cancel.omg)
  also shuts down the fresh connection's socket. This wakes pending
  HTTP/2 reads that may otherwise sleep until the socket timeout.
  The service drains completion before releasing the private GLib
  context. The handler never runs on shared or pooled connections.
  Timers cannot preempt a running consumer or unresponsive native code.
  Use external supervision where a hard wall-clock bound is required.

### Independent peers

Run `make -f tests/streaming/Makefile` with nginx including WebDAV,
nghttpd, OpenSSL 3, gzip, brotli, zstd and pigz on PATH. The fixture uses temporary keys
and loopback ports 30670–30675. It checks JSON POST and binary PUT
against an echo and saved file, compares nginx's exact request log,
and checks redirect handling and local method, size and grant refusals.
It exercises HTTP/2, chunked transfer, all three codings split across
reads, expansion limits, invalid content, both consumer cancellation
points and all three timeout outcomes. An nginx HTTP/2 peer handles
a warmup GET and delays headers for the second GET by ten seconds.
A 300 ms header deadline must return within 2.5 seconds without a
consumer callback. An independent log checks both HTTP/2 requests.
Independent encoders compress
synthetic zeroes and a 10,000-line sequence. Streaming, buffered and batch
consumers check the sequence across arbitrary output boundaries. No
public address or persistent trust change is needed.

## TLS session isolation

All messages use the [TLS guard](../tls_guard/). This includes synchronous
requests, CONNECT, batch and streaming calls. Use the documented
glib-networking GnuTLS backend. A backend without the required session
properties causes message creation to fail before sending. Each new TLS
connection requires a fresh authenticated handshake. HTTP/2 streams
may still share a connection inside one batch.

The asynchronous batch and streaming paths also dispatch up to 64
ready operations after session release. This gives libsoup's HTTP/2
GOAWAY and socket-close callbacks a chance to run before the private
context is released. It does not wait for an unresponsive peer.
The [DNS over HTTPS trace](../../tests/doh/) checks descriptor closure
across repeated HTTP/2 sessions.

The public `fetch.Cross` and `fetch.Value` aliases use the shared
[request field types](../../protocols/http/request_fields.omg). To
construct or inspect their fields, include a direct dependency on
`protocols/http` in the calling package. This dependency requires no
services.
