# HTTP/2 frame boundaries

This pure RFC 9113 reader consumes one frame at a time. Create a zeroed
State per sending direction. Call `next` after the client magic or at
the start of the server stream. Pass the direction, contiguous bytes and
the framing limit appropriate for the recipient. Without settings history,
use the 24-bit protocol ceiling and avoid claiming negotiated compliance.
Only OK advances the state. On SHORT retain the prefix and supply more
bytes. Stop on INVALID or LIMIT.

The envelope is nine bytes. Call `wire_size` with the envelope to plan a
read of the complete frame. A zero result means the envelope is short.
This size includes the header and does not validate the frame. The
[object reader](../../analysis/streams/h2_windows.omg) uses it to fetch
one frame at a time from verified storage.

Consume nine plus length on success. The
start and size identify the content range within that frame. For DATA,
HEADERS and PUSH_PROMISE this excludes padding and any prefix fields.
For other types the range covers the whole payload. The value records
a priority dependency, promised stream, error code or window increment
where applicable.

The reader checks initial SETTINGS, contiguous header block fragments,
reserved stream bits, padding lengths, fixed sizes, major SETTINGS
constraints, stream zero restrictions and self dependencies. It preserves
unknown frame types. It does not decompress HPACK, track full per-stream
state, infer peer settings across directions, validate flow-control
accounting or process encrypted bytes.

For live clients, [envelope.fill](envelope.omg) retains one server frame
across partial reads at the default 16384-byte payload limit. The
[small frame writer](write.omg) emits a client preface with push disabled,
frame headers and window updates with 31-bit stream IDs. [literal.field](literal.omg)
writes a never-indexed, uncompressed HPACK name and value, each up to 4096
bytes. The [GET](../../clients/http/http2/) and
[WebSocket](../../clients/websocket/http2/) clients own stream policy. The
[GET group](../../clients/http/http2/group.omg) uses streams 1 through 15.

Run `make check-protocols/http2 check-analysis/streams` and see
[the inspector](../../tools/inspect/) for packet attribution.

## WebSocket extended CONNECT

The optional [RFC 8441 checks](websocket.omg) operate on decompressed
header sections. The [setting tracker](connect.omg) and header checks
are pure. The caller owns stream state, peer authentication, origin
policy, deadlines and transport flow control.

1. Track `Permission` separately for each connection, starting at
   `Unseen`. Pass each validated server SETTINGS payload, without its
   nine-byte envelope, to `connect.observe`. Only `Enabled` permits
   sending an extended CONNECT. An ACK alone never enables it. A
   value other than zero or one is invalid. Revocation after enablement
   invalidates the connection, even within one SETTINGS frame.
2. Decode complete HEADERS and CONTINUATION blocks in connection
   order using one HPACK context per direction. For a client request
   call `websocket.offer`. Require `WebSocket` and a fresh client stream
   with its send side still open. Ordinary requests and other extended
   protocols do not establish tunnels.
3. Match `websocket.reply` on the same stream. A client requiring a
   specific protocol calls `websocket.reply_for` with the
   [exact token](../http/subprotocol.omg) offered on this stream. `Interim` leaves the
   offer pending. Only `Established` with an open stream admits DATA.
   Rejection, malformed headers and unsupported selections leave DATA
   outside the WebSocket decoder.
4. Pass only the DATA content range to the
   [incremental WebSocket receiver](../websocket/README.md#incremental-input).
   Each tunnel and sending direction needs its own cursor. Client
   masking and UTF-8 requirements apply. The HTTP/2 frame boundary
   does not indicate the end of a WebSocket frame.

The supported request has method CONNECT, protocol `websocket`,
scheme `http` or `https`, authority, absolute path and version 13.
The reader rejects legacy Key/Accept and Upgrade handshakes, a
declared content length on the request or successful reply and
duplicate required pseudo-fields. With `reply`, a 2xx response must decline
all extensions and subprotocols. With `reply_for`, a requested
subprotocol is mandatory. A missing, repeated, different or unsolicited
selection or any accepted extension returns `Unsupported`. The reader does not interpret the offer lists,
evaluate Origin policy or validate a URL for outbound use. See
[the checks](connect_tests.omg) for positive and refusal paths.

## HPACK

[The compression reader](hpack.omg) accepts a complete header block,
after joining HEADERS or PUSH_PROMISE to its CONTINUATION fragments and
removing any prefix fields and padding. Start with a zeroed Context per
direction and pass blocks in wire order across all streams.

Call `decode(@mutable context, bytes, @mutable result)`. Only OK
publishes fields. Each Field has name and value ranges in result.bytes
(start to middle, middle to end) and offset and length in the compressed
block. Mode distinguishes indexed fields, incremental indexing, literals
and never-indexed literals. Never log arbitrary values or reuse this
context for a different connection. A subsequent decode reuses storage.
On INVALID or LIMIT discard the block and stop using the context. Wire
frame boundaries remain useful after a compression error.

The profile accepts 32-bit integers with up to five continuation octets,
a 4096-byte dynamic table including entry overhead, 128 fields per
block, and 16 KiB each of encoded input and decoded string bytes. A pair
of leading size updates must put the smaller value first. The standalone
decoder cannot infer SETTINGS exchanges or validate HTTP semantics.
[Static tables](tables.omg) use RFC 7541 appendices A and B, transcribed
using python-hpack 4.0.0's constants. The binary tree consumes one bit per
step. Reject EOS and padding other than at most seven one bits.

Tests include the Huffman request sequence from RFC 7541 appendix C.4,
an independent encoded value containing every octet, illegal references,
size updates, truncated integers, corrupt Huffman symbols and a wrapped
dynamic table. No Python dependency is needed to run the suite.
