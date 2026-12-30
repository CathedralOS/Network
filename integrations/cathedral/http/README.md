# HTTP over a Cathedral broker stream

Use [client.omg](client.omg) on a worker with an authenticated channel
to a provider that grants access to an entire TCP service. A single
session can issue several GETs and [binary PUTs](#send-a-binary-put) on
one socket. The [guest example](../../../examples/resources/)
follows a manifest and
loads a stylesheet and badge while a second task fetches an asset. The
[gallery](../../../examples/gallery/) splits send and receive when its
application cannot accept the next image.

To answer a GET on the other end of a broker channel, see
[Serve one fixed resource](#serve-one-fixed-resource).

## Ownership

The provider controls the connection address, source and destination
ports, send limit and expiration with a [stream permit](../streams/).
The application supplies the separate canonical origin it trusts for
the authorized service. Its [request policy](../../../clients/http/) checks
every target against that origin. Neither party infers authority from a
URL or an HTTP response. A raw stream grant lets its holder send other
bytes to that service. For a grant restricted to a particular path or
method, use a [provider that checks requests](../../../examples/cathedral/service/).

## Calls

Use one zeroed `Session` and exclusive use of the channel. Supply the
kernel binding and imports shown in the [guest Build](../../../examples/resources/build.omg).

1. `open` takes a kernel gate, mutable session, IPC channel, trusted
   cleartext origin, request budget from 1 to 16, and an absolute kernel
   tick deadline for the whole session. TCP connects asynchronously.
2. `get` takes the gate, session, absolute URL and mutable body slice.
   The call drives short writes and reads, waiting one tick on
   `WouldBlock`. Reuse first checks for unsolicited bytes or idle
   shutdown. There is no replay on a stale connection.
   With a matching provider, `get_when_ready` takes the same arguments
   and uses [deferred reads](../streams/#wait-for-readable-data) for the
   response. The reuse probe is always immediate. The request budget,
   absolute deadline and terminal cleanup rules apply to both calls.
3. For `Received`, inspect the HTTP status and use only the returned
   body prefix. Reuse the connection only if `reusable` is true.
   The final request asks the server to close, waits for EOF, sends
   FIN and confirms TCP closure before releasing the broker flow.
   A server announcing an earlier close stops reuse as well.
4. `Denied` rejects a URL locally, leaving an open session unchanged.
   A framing or transport error ends the session and attempts cleanup.
   Ignore the body on any failure. If the channel has expired or a
   command failed ambiguously, discard its rights. The provider owns
   final revocation and enforces a separate expiration.
5. Use `cancel` to abandon an open session between calls. A concurrent
   provider can revoke its permit at any time. There is no concurrent
   use of one client structure. Cancellation discards local work
   without sending a reset.

## Resume a download

Use [`start_download`](client.omg) with a fresh zeroed `Download`, the
absolute URL and independently known total size. It copies up to 4096
URL bytes and records the size. The session checks the URL against
its authorized origin at each request.

1. Reserve enough requests on the session for the desired intervals.
   Call `download_when_ready(gate, session, transfer, body)` with a
   1–8192-byte destination. It requests the next contiguous interval,
   shortening the last one to the exact remaining length.
2. On `Received`, use precisely the returned body prefix at the
   previous offset. The adapter advances `transfer.completed` only after
   [206 and ETag validation](../../../clients/http/#read-a-byte-range)
   and any required final shutdown. The first ETag is kept for the
   next If-Range request. Stop when `completed == total`.
3. Keep the transfer private. Only the same representation under the
   same authority may continue it. A later connection needs a fresh
   permit and HTTP session. There is no automatic reconnect.
4. On failure the body and checkpoint are unchanged. Do not combine
   a failed interval with previously accepted data. The example
   aborts on a changed or missing ETag and reports the retained byte
   count. The application decides whether to start over.

The adapter holds the transfer, session, a 4864-byte request buffer,
a 16384-byte frame buffer and an 8192-byte scratch area in addition
to the caller's destination. The [live example](../../../examples/resources/download/)
uses the same 4096-byte destination five times. No file writes or
persistent checkpoint are implicit. See the [expiry example](../../../examples/resources/download/resume.md)
for two sessions with distinct grants on one application channel.

## Send a binary PUT

Open the session exactly as above. Pass the gate, session, absolute URL,
immutable payload and a separate mutable response body to
`put_when_ready`. An admitted request has a fixed 1–16,384-byte body.
The [header](../../../clients/http/#upload-a-binary-body) uses a 4608-byte
scratch buffer. The caller keeps the payload stable through return.

A broker WRITE charges its entire offered page even when TCP accepts
only a prefix. For each body chunk the client first sends a 12-byte
readiness request. With write credit it offers at most 512 bytes. It
advances over the confirmed prefix only. A stalled writer waits one tick
before probing again. The deadline covers both header and body. Each
phase has its own maximum of 4,097 attempts. A readable or closed stream
during a body probe aborts the upload, cancels the session and reports
`Disconnected` or `Expired`. An early HTTP status is unavailable to this
caller. Check the [413 capture](../../../examples/resources/upload/) to
see what a peer can report independently.

Inspect `session.upload` for the last admitted PUT, including after
transport failure. `probes` counts readiness calls. `writes` and
`offered` count calls and bytes submitted to the stream client.
`queued` and `partial` count acknowledged bytes and short writes.
These counters exclude headers. They cannot establish remote delivery
or rule out an unconfirmed write. A local denial leaves the prior
counters unchanged.

Only `Received` makes the response status and body prefix usable. Decide
whether that status permits further requests. The [example](../../../examples/resources/upload.omg)
uses a GET after 201 and cancels after 409.

## Application backpressure

Use `begin(gate, session, address)` to send a GET while postponing
delivery. `Send` confirms that the entire request has been passed to
the broker. Do not write it again. When ready, call
`finish_when_ready(gate, session, expected, body)` for the sole pending
response. Supply a required Content-Type such as `text/css` or the
empty string to skip the [type check](../../../clients/http/).
Until then TCP's receive window bounds incoming data and the original
deadline keeps running. Call `cancel` to abandon the pending response.
A second GET cannot replace the first. Finishing without a pending
exchange returns `Invalid` or `Closed` without reading from the channel.

Each GET uses a 4608-byte request scratch area and a separate
16384-byte response area including headers and framing. The caller supplies
additional body storage. Each send, receive or shutdown loop has at
most 4096 retries after the first attempt. The deadline applies to
local IPC as well as retries. Only a complete, accepted response
permits using the body. There is no TLS, cache, automatic redirect,
decompression or pipelining.

## Inspect the exact exchange

Use `get_recorded(gate, session, address, tag, exchange, body)` with a
caller-owned `Exchange` to retain both HTTP messages. Empty `tag` issues
an unconditional GET. A nonempty [ETag](../../../clients/http/#conditional-get)
adds If-None-Match. The call uses the same immediate reuse probe, deferred
response reads, session deadline and closure checks as `get_when_ready`.

Only `Received` authorizes reading `exchange.request[..exchange.sent]`
and `exchange.response[..exchange.received]`. Inspect
`session.requests.reader.message` before starting the next request.
Apply media type and status policy in the caller. On failure both lengths
are zero, including after an ambiguous write. Keep the buffers private
and never use a zero length as permission to resend.

The caller reserves 4864 request bytes, 16384 response bytes and a
separate body slice. The [gallery reload](../../../examples/gallery/reload/)
binds a cache decision to the exact serialized request and response,
including the validator and selected variant fields.
The [redirect exercise](../../../examples/gallery/redirects/) uses the
same buffers to authorize each new GET and withhold intermediate bodies.

## Serve one fixed resource

Use [server.omg](server.omg) when the caller already has a
[listener channel](../streams/#serve-incoming-connections). The
[paired guest example](../../../examples/streams/guests/http.md) shows
both sides of the exchange. Give the worker a socket deadline and call
`serve(gate, channel, deadline, origin, address, body, progress)`.
The deadline is an absolute kernel tick. The two URL slices contain
the authorized cleartext origin and one absolute same-origin resource.
Supply at most 16,384 bytes and a mutable `Progress` record.

The worker generates the permitted HTTP/1.1 request with the same
one-request [client](../../../clients/http/) as its peer. It collects
at most 1188 bytes of headers. Only a byte-for-byte match gets the
fixed body, including matching Host, target and connection policy.
Changing a header spelling can change the decision. This interface
serves one request per connection. It never interprets a path as a
file name, follows redirects or echoes input.

| Outcome | Effect |
| --- | --- |
| `Served` | Sent 200, the exact body as `application/octet-stream` and closed. |
| `Refused` | A different parseable bodyless GET got an empty 403 and closed. |
| `Invalid` | Configuration or size check failed before OPEN. |
| `Malformed` | Request outside the accepted framing or method. No response sent. |
| `Failed` | Transport, IPC, deadline or shutdown failure. Part of the response may already have been sent. |

A declared length, chunked framing or trailing bytes already in the
header read fail the framing check. Later bytes cannot select another
response. Unread bytes can prevent a clean shutdown. On failure the
worker attempts cleanup. The provider remains responsible for
revocation. Configure [listener retention](../streams/#let-a-listener-service-the-last-ack)
for a server closing first if the deadline cannot cover TIME_WAIT.

Each call clears `Progress`. The record counts bytes read and accepted
for writing, write calls accepting less than one offered page, blocked
turns and resumptions after a block. A readiness check precedes each
write so a closed peer window need not spend the IPC budget repeatedly
on payload. Only a reader can confirm delivery to its application.
