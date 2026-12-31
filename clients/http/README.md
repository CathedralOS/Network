# HTTP/1.1 sessions

Use [client.omg](client.omg) for a bounded group of requests to one
authorized cleartext origin. This is a pure protocol client. The caller
opens and drives the TCP connection and owns the deadline and buffers.
Use [GET](#run-a-request) to retrieve a resource and [PUT](#upload-a-binary-body)
to send a fixed-length representation.
The [Cathedral adapter](../../integrations/cathedral/http/) supplies
these turns for two [guest applications](../../examples/resources/).
For a streaming GET over an authenticated connection see [HTTP/2](http2/).
For authenticated HTTPS with system libraries see [hosted HTTP](../../hosted/http/).

## Open a tunnel

[tunnel.omg](tunnel.omg) builds a CONNECT request for an independently
approved HTTPS destination. Treat the entire `Opening` as a secret. Send
its used prefix only over a verified TLS connection to the approved
proxy. For each new chunk of the reply call `receive` with **new bytes**
only. The reply owns a 16 KiB prefix. Only `Open` permits the next TLS
handshake. A legacy HTTP/1.0 rejection can report a 4xx or 5xx status
but cannot open a tunnel. See [the hosted caller](../../hosted/routed_https/#authenticated-https-proxy)
for grants, trust, credentials and deadlines.

## Run a request

1. Create a zeroed `Session`. Call `bind` with a trusted, canonical origin
   such as `http://demo.invalid:8080` without a trailing slash, and a
   budget of 1–16 requests. Independently authorize the actual IP address
   and port before opening a connection. Use this client only on a
   dedicated stream to that peer.
2. Call `get` with a complete URL and a mutable output slice. A 4608-byte
   buffer suffices. [Target parsing](../../protocols/url/) removes the
   fragment and normalizes the path. A different scheme, host or port
   yields `Denied` without spending a request or touching the output.
   The [writer](request.omg) serializes the origin-form target and Host.
   It asks for identity coding and adds Connection close on the final GET.
3. After `Send`, write exactly the indicated prefix, looping on short
   writes. On an ambiguous or failed write call `stop` and discard the
   connection. Never replay the prefix automatically.
4. Call `receive` with the **entire** growing response prefix. Retain
   earlier bytes, append new data on `More`, and pass EOF only after
   transport confirmation. Supply a separate body slice. `Received`
   returns the status, body length and permission to reuse the connection.
   Treat only that body prefix as valid, including for non-2xx responses.
   Record headers from `session.reader.message` before the next request.
5. Reuse only after a complete response with `reusable` true. Discard a
   connection with unexpected idle bytes or an unconfirmed write. A
   server announcing close or a final request requires EOF before body
   delivery. Release the transport after any terminal response or error.

When a response determines how many resources remain, call
`close_after_next` between exchanges to reduce the remaining budget
to one. This marks the next accepted request as final and preserves the
restriction across local denials. It cannot reopen a retired session.

To validate a representation before copying it to the application,
use `receive_as(session, bytes, eof, expected, body)` on every response
prefix. A nonempty `expected` such as `text/html` requires a single
Content-Type field matching the bare type and subtype without parameters.
Only the two tokens compare case-insensitively. A parameter on either
the expectation or the response, duplicate fields or an absent field
yield `Unsupported` and retire the session. Empty `expected` keeps the
default behavior.

## Inspect a redirect

After `Received`, call [response.redirect](response.omg) with
`session.reader.message` and that exact complete response. It returns
a nonempty Location span for GET responses with status 301, 302, 303,
307 or 308 and a single nonempty Location header. A zero-length span
refuses the hop. This is a reference in the original response buffer.
Validate it, resolve it against the current URL, check authority and
path, and apply cycle and request limits before issuing another GET.
See the [guest example](../../examples/gallery/redirects/) for a
same-origin policy and packet evidence.

## Conditional GET

Use `get_with_validator(session, address, tag, out)` to send
If-None-Match with a single strong or weak ETag. Pass the original
quoted value from a [private cache lookup](../cache/) for this exact
resource, credential scope and request variant. Empty `tag` selects
the ordinary GET. A 4864-byte output holds the largest request and a
256-byte validator. A malformed tag, wildcard or list yields `Invalid`.
A longer tag yields `Limit`. Neither spends the request budget.

Read the response with `receive`. A 304 can omit Content-Type and can
state the representation's full Content-Length. It delivers zero body
bytes. Only a successful validation of the original lookup authorizes
reusing the earlier representation. An unassociated 304 cannot supply a
body. See the [guest reload](../../examples/gallery/reload/) for both
unchanged and replaced resources.

## Upload a binary body

Call `put_head(session, address, body_length, out)` on the same bound
session. Use a length of 1–16,384 bytes and a 4608-byte header buffer.
The [writer](request.omg) emits PUT with a single decimal Content-Length,
Content-Type `application/octet-stream` and the same Host, identity and
closure rules as GET. A size outside the limit or a short output buffer
returns `Limit`. A denied target leaves the output and budget untouched.

After `Send`, write the indicated header prefix **and exactly the declared
body length**. Keep both private and stable until sent. Handle short
writes by advancing only over confirmed bytes. Stop the session on an
ambiguous write, early reply, timeout or cancellation. Never infer
whether the server stored a partial request. No automatic retry,
pipelining, Expect exchange, chunked request or redirect is supported.

Use the existing response path once the entire payload is queued. Check
the HTTP status even after `Received`. A PUT response cannot use 304.
Reuse after a non-success response also requires application approval.
The [guest adapter](../../integrations/cathedral/http/#send-a-binary-put)
takes the body slice directly.

## Read a byte range

Use `get_range(session, address, first, count, total, validator, out)`
for a known-length resource. The [header writer](request.omg) adds
one closed byte interval. The origin, request budget, short-buffer
and connection rules are the same as for GET. Use a 4864-byte output
for a maximal request. Only send the prefix returned by `Send`.

- `total` is a positive size of up to 18 decimal digits, pinned by
  the caller. The interval starts at the zero-based `first` and spans
  1–8192 bytes. It must fit inside that representation.
- The first interval at zero may omit the validator. Continuations
  require the exact strong ASCII ETag for the same URL and variant.
  The client writes it as If-Range. A weak tag or invalid interval
  fails locally without spending a request.
- [Verify](interval.omg) the 206 response before copying any bytes.
  Require the exact range, whole length, body count and a single strong
  ETag of at most 256 bytes. This wraps the [shared interval parser](../../protocols/http/range.omg).
  A full 200 response, changed tag, missing tag or multipart reply
  retires the session. No automatic restart or append is safe.
- After `Received`, save the approved prefix
  `session.selection.tag[..session.selection.tag_length]` before
  issuing another request. The caller owns storage and the committed
  offset. The [Cathedral adapter](../../integrations/cathedral/http/#resume-a-download)
  maintains those values across intervals.

A server supplies the ETag. Verify integrity
separately before trusting downloaded data.

## Bounds

The [framer](../../protocols/http/) handles split headers, fixed lengths,
chunks, 204 and 304. [Session policy](response.omg) requires one final
HTTP/1.1 response. It rejects ambiguous fields, extra bytes, content
coding, nonempty trailers, upgrades, informational and close-delimited
responses. A response including framing fits within 16384 bytes, 64
fields and 64 body parts. A smaller body slice enforces a lower limit.
There is no pipelining, redirect following, cookie store, caching,
cross-origin permission or TLS. Transport adapters may use `Expired`
and `Disconnected` to report I/O failures.

## Pure HTTP/1.1 server and full-method streaming client

Use [server.omg](server.omg) and [streaming.omg](streaming.omg) when driving
HTTP/1.1 server endpoints or arbitrary-method streaming clients without host
dependencies (`reaches none`):

- **Server (`server.omg`)**: `parse_request_head` enforces strict RFC 9112
  framing rules (refusing `Content-Length` + `Transfer-Encoding` smuggling,
  duplicate `Content-Length`, and missing HTTP/1.1 `Host`), `decode_chunk`
  parses incremental chunked request bodies and trailing headers, and
  `write_continue`, `write_response_head`, `write_chunk`, `write_final_chunk`,
  and `write_sse_event` emit verified response heads (forcing `BODY_NONE` on
  `HEAD`/204/304), chunked payloads, trailers, and SSE frames.
- **Streaming client (`streaming.omg`)**: `write_request_head` supports any
  HTTP method, custom headers, `Expect: 100-continue`, keep-alive, and either
  fixed-length or chunked uploads; `parse_response_head` surfaces `1xx`
  responses as `INTERIM` before the final response head.
- See [server_tests.omg](server_tests.omg) for Native+Psi verification of
  client/server round-trips, chunked SSE + trailers, and smuggling refusals.

Run `make check-clients/http` from the repository root.
