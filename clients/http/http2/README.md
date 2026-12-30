# HTTP/2 GET on one authenticated connection

[session.omg](session.omg) drives stream 1 from a client preface to a
single final response. The caller authorizes the origin and peer, verifies
TLS and exact ALPN `h2`, owns the connection, and enforces the deadline.
See [the selected-socket adapter](../../../hosted/routed_https/http2.omg).
The package has no network, clock or crypto authority.

## Drive the session

1. Start a zeroed Session. Give `begin` a checked
   [target](../../../protocols/url/target.omg) from `url.prepare`, a
   separately authorized Cookie value or empty slice, a body limit of
   0–16777216 bytes and an 8704-byte output buffer. Zero refuses the
   start. Send all 39 returned bytes before reading the server.
2. Call `receive` with each authenticated input prefix and the reusable
   output buffer. Advance by `event.consumed`. The shared
   [envelope](../../../protocols/http2/envelope.omg) retains partial
   frames. Reoffer any remaining suffix after handling the event.
3. On `Head`, inspect `session.response.fields` and ordered
   `session.response.headers`. On `Body`, consume
   `session.input.bytes[position..stop]` before the next turn. This
   range excludes padding. The session length includes the new range.
   Both events and `Progress` can carry completion.
4. After accepting the event, send exactly `event.write` bytes before
   the next turn, including any window updates accompanying a body.
   A zero count needs no write. On cancellation, failed I/O, premature
   EOF, expired deadline or an error event discard the connection and
   any tentative result. Never replay a partial write.
5. Commit only on `complete`. Check HTTP status separately. Release the
   connection and discard any remaining bytes. This client has no other
   streams, redirects, automatic retries or connection reuse.

## Decisions and limits

[Request fields](request.omg) are never indexed. The client disables
push, waits for peer SETTINGS and a positive stream allowance, and checks
the peer header list limit before sending. [Control handling](control.omg)
acknowledges SETTINGS and PING, checks window increments and returns
stream and connection credit after at least 32768 DATA octets including
padding. A clean GOAWAY covering stream 1 permits its completion.

[Response handling](response.omg) carries HPACK state through up to
eight informational sections. Each section fits in 16 KiB compressed and
16 KiB decoded. Up to 64 final fields fit in 16 KiB including delimiters.
The client requires identity coding, no trailers, 16384-byte maximum
frame payloads and at most 65536 frames. It checks declared sizes, bodyless
statuses and END_STREAM. See [events.omg](events.omg) for portable result
identifiers. `Refused` covers unsupported response policy or a peer header
limit, `Reset` covers stream reset or a failed drain, `Invalid` signals
a framing or session error and `Limit` signals a resource ceiling.

Run `make check-clients/http/http2` at the repository root.
