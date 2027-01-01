# HTTP/2 full-method streaming client and server

[session.omg](session.omg) drives stream 1 from a client preface to a
single final response for `GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE`,
and `OPTIONS`, with formally verified flow-controlled `DATA` uploads. The
caller authorizes the origin and peer, verifies TLS and exact ALPN `h2`,
owns the connection, and enforces the deadline. See
[the unified HTTPS client](../../../hosted/unified/client.omg) and
[the selected-socket adapter](../../../hosted/routed_https/http2.omg).
The package has no network, clock or crypto authority.

## Fetch several resources

Use [group.omg](group.omg) to run one to eight anonymous GETs on a
single authorized origin. The [hosted caller](../../../hosted/routed_https/#stream-a-group)
provides a complete transport example.

1. Zero a Group. For each item call `add` with the exact same authorized
   HTTPS origin, a URL and a body limit of 0–16777216 bytes. A single
   rejection disables the whole plan. Call `begin` and send the 39-byte
   preface before processing input.
2. Call `receive` for each input chunk. Advance by `event.consumed`.
   For a head, body or completion, `group.input.frame.stream >> 1`
   gives the zero-based input row. The matching entry owns the headers,
   status and length. Use the same body range as the single session.
   `event.complete` applies to that row alone.
3. Send each nonempty control write before continuing. After consuming
   buffered input, call `dispatch` until it returns a zero write, sending
   each new request in full. Use 8704 bytes of output space. Repeat this
   step after processing more input, including a SETTINGS change or
   response completion. The peer can reduce concurrency to zero.
4. Stop when `completed == count`, before calling either entry again.
   Stop on any error, including a reset or a GOAWAY that leaves a
   request unserved. Discard partial work, close and never retry
   automatically.

The group shares one HPACK decoder and connection window. Each stream
owns an informational response count, content length, field block and
[credit](credit.omg). The connection recovers credit for padding and
the final frame of a finished stream while other transfers continue.
A group admits at most 65536 frames across all streams.

## Drive the session

1. Start a zeroed Session. For an anonymous or cookie-bearing `GET`, call
   `begin` with a checked [target](../../../protocols/url/target.omg) from
   `url.prepare`, a separately authorized Cookie value or empty slice, a
   body limit of 0–16777216 bytes and an 8704-byte output buffer. For
   arbitrary HTTP methods (`GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE`,
   `OPTIONS`), custom extra headers (`Name: Value\r\n`, automatically
   lowercased with RFC 9113 §8.2.2 forbidden connection/host/pseudo/CL
   headers rejected), and optional request bodies, call `begin_request`.
   Zero refuses the start. Send all 39 returned bytes before reading the
   server.
2. Call `receive` with each authenticated input prefix and the reusable
   output buffer. Advance by `event.consumed`. The shared
   [envelope](../../../protocols/http2/envelope.omg) retains partial
   frames. Reoffer any remaining suffix after handling the event.
3. After the peer sends its `SETTINGS` and `receive` emits stream 1's
   `HEADERS`, stream request body bytes (when `has_body` is true) via
   `write_data` (checking available credit with `send_window`). Each call
   clamps the emitted `DATA` frame to `min(payload, peer_stream_window,
   peer_connection_window, 16384, output.length - 9)`, conserves both
   flow-control windows exactly, and sets `END_STREAM` only when the
   caller's final slice finishes completely.
4. On `Head`, inspect `session.response.fields` and ordered
   `session.response.headers`. On `Body`, consume
   `session.input.bytes[position..stop]` before the next turn. This
   range excludes padding. The session length includes the new range.
   Both events and `Progress` can carry completion.
5. After accepting the event, send exactly `event.write` bytes before
   the next turn, including any window updates accompanying a body.
   A zero count needs no write. On cancellation, failed I/O, premature
   EOF, expired deadline or an error event discard the connection and
   any tentative result. Never replay a partial write.
6. Commit only on `complete`. Check HTTP status separately. Release the
   connection and discard any remaining bytes. This client has no other
   streams, redirects, automatic retries or connection reuse.

## Decisions and limits

[Request fields](request.omg) are never indexed. The client disables
push, waits for peer SETTINGS and a positive stream allowance, and checks
the peer header list limit before sending. [Control handling](control.omg)
acknowledges SETTINGS and PING, tracks outbound stream and connection
flow-control credits (`peer.stream_sent`, `peer.connection`,
`peer.body_done`), checks window increments and returns stream and
connection credit after at least 32768 DATA octets including padding. A
clean GOAWAY covering stream 1 permits its completion.

[Response handling](response.omg) carries HPACK state through up to
eight informational sections. Each section fits in 16 KiB compressed and
16 KiB decoded. Up to 64 final fields fit in 16 KiB including delimiters.
The client requires identity coding, no trailers, 16384-byte maximum
frame payloads and at most 65536 frames. It checks declared sizes, bodyless
statuses and END_STREAM. See [events.omg](events.omg) for portable result
identifiers. `Refused` covers unsupported response policy or a peer header
limit, `Reset` covers stream reset or a failed drain, `Invalid` signals
a framing or session error and `Limit` signals a resource ceiling.

## Pure HTTP/2 server and gRPC framing

Use [server.omg](server.omg) for a pure (`reaches none`) RFC 9113 HTTP/2
server state machine supporting up to 32 concurrent client-initiated odd
streams (`MAX_STREAMS`):

- `step_input` validates the 24-byte client connection preface, handles
  `SETTINGS`/`ACK`, `PING`/`ACK`, `WINDOW_UPDATE`, `RST_STREAM`, `GOAWAY`,
  HPACK request `HEADERS` (with dynamic table state via
  [hpack.omg](../../../protocols/http2/hpack.omg)), and `DATA` frames while
  strictly enforcing connection and per-stream receive windows.
- `write_server_settings`, `write_settings_ack`, `write_ping_ack`,
  `write_response_headers`, `write_response_data`, `write_trailers` (for
  gRPC `grpc-status` trailing `HEADERS` with `END_STREAM|END_HEADERS`),
  `write_rst_stream`, and `write_goaway` serialize bounded HTTP/2 frames.
- See [server_tests.omg](server_tests.omg) for multiplexed gRPC + GET
  sessions, flow-control accounting, and invalid preface / even-stream
  refusals.

Run `make check-clients/http/http2` at the repository root.
