# HTTP/1.1 message framing

The pure `network_http` package frames one RFC 9112 request or response from a retained byte stream. It performs no I/O, allocates no heap storage and keeps offsets into the caller's bytes. It never treats one socket read as one message.

[Subprotocol tokens](subprotocol.omg) support HTTP/2 and HTTP/3
WebSocket negotiation. Record a single nonempty HTTP token of at most
128 bytes. Repeated selections fail, including identical duplicates.
Compare the token byte for byte. A zeroed token represents no selection.

## Feeding input

Import `{network_http}/wire.omg` as `http`. Start with `mutable stream: |http|::Stream;`. Before a response to HEAD or CONNECT set the corresponding `response_to_head` or `response_to_connect` flag. The caller owns request/response association.

Call `|http|::feed(@mutable stream, bytes, eof)` with the entire current prefix. Keep that prefix unchanged and append newly received bytes. Parsing resumes at the saved position, including when a read splits a CRLF. Pass true for EOF only when the transport has definitively ended. A short packet capture alone does not establish EOF.

- `SHORT` requests a longer prefix or an EOF notification.
- `OK` completes one message. Advance by `stream.message.consumed` and start a fresh Stream on any unconsumed suffix. A 1xx response can precede a final response. On a successful CONNECT or 101 switch, `tunnel` signals a handoff to the caller.
- `INVALID`, `TRUNCATED`, `UNSUPPORTED` and `LIMIT` are terminal. Discard the parser. No automatic resynchronization is attempted.

`message.fields[0..count]` gives name/value spans, preserving order, duplicates and trailer provenance. Values exclude surrounding optional whitespace. `message.body[0..parts]` gives payload spans in order, with chunk framing excluded. Each span is a byte offset and length relative to the retained input. Use the first `body_length` bytes across these spans. Header metadata can become available before completion. Only OK authorizes treating the message as complete.

For a complete ETag field value, use [syntax.entity_tag](syntax.omg)
to accept one strong or weak validator. Use `strong_tag` when a weak
validator is ineligible. The checks reject lists and `*`. They leave
field cardinality, size limits and association with a particular
representation to the caller.

Use [date.timestamp](date.omg) for IMF-fixdate validators from 1970
through 9999. It returns UTC seconds since the Unix epoch. Invalid
calendar days, inconsistent weekdays, leap seconds and obsolete
formats return `date.INVALID`. Cache age is a separate policy decision.
[request_fields.valid_condition](request_fields.omg) checks a single
printable date or entity tag for a private conditional GET. An empty
value requests an unconditional GET.

## Framing ordered segments

Use [segments.omg](segments.omg) to count a large body, observe message
boundaries and inspect the opening headers without keeping the body.
For example, a packet observer can own these values per active message.

```omega
mutable stream: |wire|::Stream;
mutable opening: [u8; 32768];
mutable framing: |segments|::Framing;
```

Set the response context just as for `wire::feed`. Call
`segments::feed(@mutable stream, @mutable opening[..], @mutable framing, bytes, eof)`
with **only new bytes in order**. Pass an empty slice for a bare FIN.
On `SHORT` keep all three values for the next segment. On `OK` the
logical end of this message is `stream.message.consumed`. Subtract
the value of `stream.previous` from **before** the call to find how
many bytes of this segment belong to this message. Start a new parser
for any remaining bytes. Other results are terminal.

The opening, including the empty line, must fit the caller's buffer.
Read only its first `header_length` bytes. Chunk and trailer offsets
refer to the full logical message, potentially far outside that buffer.
The caller must keep a separate copy to read those bytes. Framing adds
8,194 bytes for a partial line or CRLF. It accepts an observed extent
through 2,147,483,647 bytes and uses the same line, chunk and field
limits as the [verified window reader](#reading-verified-windows).

## Streaming an entity as it arrives

For a long-lived body, keep only the opening header and the current
input slice. [The entity decoder](entity.omg) separates transfer framing
from content coding and application records.

1. Call `wire.read_headers` on a fresh Stream with a contiguous prefix.
   Supply HEAD or CONNECT response context as usual. On SHORT, retain
   the prefix and try again with a **fresh** Stream. On OK, check the
   header fields and begin at `message.header_length`. OK here describes
   the opening only. The retained and window readers refuse this Stream.
2. Start a decoder with `entity.begin(@stream)`. Call `entity.next`
   with the decoder, unconsumed suffix and a flag for confirmed EOF.
   Advance by `consumed` after each call. DATA returns contiguous
   entity bytes at `[start..consumed]`. Consume those bytes and call
   again, even when only an empty suffix remains.
3. SHORT needs fresh input. OK marks the precise message boundary.
   For close-delimited bodies only transport EOF completes framing.
   Other outcomes are terminal. Bytes delivered earlier remain
   provisional until the final OK. A truncated or malformed suffix
   can follow an otherwise well-formed data chunk.

The stream reader uses the same header grammar, permits fixed lengths
and individual chunks up to 2,147,483,647 bytes and retains no list of
earlier chunks. A size line accepts up to 16 hexadecimal digits.
Extensions and nonempty trailers are unsupported. Bound total bytes,
elapsed time and event counts at the caller.

## Checking the response media type

Use [media.parse](media.omg) on a single Content-Type field. A valid
result gives byte ranges for the original type/subtype and an optional
charset label without quotes. A zero length means the sender omitted the
label. The parser accepts up to 2,048 bytes, spaces or tabs around the
field and semicolon, and one token or quoted token after `charset=`.
It rejects duplicate, extra, escaped and incomplete parameters. This
strict subset of [RFC 9110 section 8.3](https://www.rfc-editor.org/rfc/rfc9110#section-8.3)
does no MIME sniffing or error recovery.

The consumer selects its own media types and encoding labels. Compare
the original essence with `syntax.same` and ASCII case folding. For
`Text/HTML;charset="UTF-8"`, the first span covers `Text/HTML` and the
second covers `UTF-8`. Check for duplicate fields, appropriate response
status and valid body bytes separately. Keep the original bytes for
integrity checks.

`media.event_stream` retains the narrower `text/event-stream` profile
shared by the [EventSource client](../../clients/eventsource/) and
passive observation.

## Reading verified windows

Use [window.omg](window.omg) when an external store can supply complete,
unchanged bytes from the start of a message through a known EOF. A
validated [TCP range index](../../analysis/tcp/#export-with-payloads-in-external-storage)
is one example. A socket prefix or packet with a missing tail cannot
certify the stream extent.

1. Start with a fresh `Reader`. Set response context on `reader.stream`
   for HEAD or CONNECT before the first call. Keep `extent` fixed at
   the number of available bytes including any pipelined messages.
2. Read at `reader.offset` and call `feed(@mutable reader, extent, offset, bytes)`.
   A window of 8,194 bytes or the remaining suffix guarantees progress.
   A shorter window can return `SHORT` at the same offset.
3. On `SHORT` repeat using the updated offset. This can skip a complete
   body or land at the CRLF terminating a chunk. The caller guarantees
   availability of skipped body bytes. The parser checks the framing.
4. On `OK`, read `reader.stream.message`. Its field and body offsets are
   relative to the message start. Advance by `consumed` and reset the
   reader for the next message. All other results are terminal.

The verified profile accepts an extent up to 2,147,483,647 bytes.
Both profiles share the grammar and field, chunk and line budgets in
[wire.omg](wire.omg). The retained profile still caps bodies at 1 MiB.
The [tests](tests.omg) include large fixed, chunked and close-delimited
messages, a missing CRLF and a changed extent.

## Writing a fixed-length response

Import `{network_http}/response_head.omg` as `response_head`. Supply a
final status, reason phrase, optional content type, body byte count and
connection policy. The writer owns no socket or body buffer.

```omega
mutable head: [u8; 256];
let result: |response_head|::Outcome = |response_head|::fixed(
    @mutable head[..], 200, "OK", "text/plain", 3, |response_head|::Connection::Close
);
```

For `Written { length }`, send the first `length` bytes followed by the
three body bytes. `Short { required }` reports the exact space needed
without modifying the destination. `Persistent` omits the Connection
field. An empty content type omits that field. The caller selects a
valid media type and supplies printable ASCII for both text arguments.
The writer rejects controls and out-of-range status codes with `Invalid`.
Status 205 requires zero length.

Informational replies, 204 and 304 return `Unsupported`. Use this writer
only for responses that permit a Content-Length field. The caller
handles method-specific semantics, including suppressing the body for
HEAD and choosing different framing for a successful CONNECT. The
length can span a full `u64`. The reader's retained-body limit below
applies to input.

## Coverage

- RFC 9112 §§2–6. Strict CRLF, one space between start-line components, token method, visible request target, exactly one nonempty Host on requests, field-name syntax and trimmed optional whitespace. Status codes 100–599. Responses without other framing finish at EOF when a body is permitted.
- RFC 9112 §7.1. Single chunked transfer coding with hexadecimal sizes, per-chunk CRLF, terminal zero chunk and optional syntactically checked trailers. Host and framing fields cannot be trailers.
- Reject duplicate Content-Length, comma-separated lengths, repeated Transfer-Encoding, simultaneous length and transfer coding, forbidden framing on informational, 204 and successful CONNECT responses, line folding and whitespace before a colon. This profile deliberately refuses some inputs that a more permissive recipient might normalize.
- Limit each line to 8192 bytes excluding CRLF, the combined field count including trailers to 64, the data chunk count to 64 and the declared or captured body in the retained profile to 1 MiB.
- Unsupported profiles include additional transfer codings and chunk extensions. This package does not validate full URI or authority grammar, route requests, interpret general field semantics, validate upgrade handshakes, decompress content or implement HTTP/2 and HTTP/3. The application must apply its own host and trailer policies.

Run `omega build --compare-tests --build-dir build/http protocols/http/build.omg` at the repository root. Fixtures cover byte-at-a-time delivery, split CRLF, pipelines, ambiguous lengths, malformed fields, trailers, EOF and bodyless response contexts.

## Decoded response fields

Use [response_fields.omg](response_fields.omg) to check a decoded
HTTP/2 or HTTP/3 GET field section and its final body length. The
[metadata writer](metadata.omg) stores already validated fields with
ordered spans. It keeps duplicates and empty values, including separate
Set-Cookie fields. The bytes use a normalized name, colon, space, value
and CRLF layout. They do not reproduce compressed wire bytes.
The hosted HTTP adapter retains its own public types and uses the same
writer as [HTTP/3](../../hosted/http3/).

## Method classification

[method.omg](method.omg) maps a parsed, case-sensitive method token to
GET, HEAD, CONNECT, POST, PUT, DELETE, PATCH, OPTIONS, TRACE or an opaque
`other` category for analysis. It performs no token validation. The
framer accepts extension methods according to the usual token grammar.

## Verify a single byte range

[range.omg](range.omg) reads and writes one closed inclusive
`bytes=first-last` interval. `length` returns zero for invalid bounds.
The decimal profile supports representation sizes up to 18 digits.
`strong` accepts one ASCII strong ETag up to 256 bytes, including quotes.

Pass the request interval, optional exact validator, status and
provider-validated [metadata](metadata.omg) to `verify`. A successful
`Part` contains a positive expected body length, the complete size and
any strong tag. A zero length rejects the response. The verifier
requires a single identity-coded 206 and a known size. It rejects
duplicates, multipart data, wrong offsets, coding changes, a changed
validator and a mismatched declared length. Check the delivered byte
count and completion separately. The [browser adapter](../../hosted/cors/#read-one-interval)
enforces those checks, CORS exposure and prior representation size.

## Cross-origin request fields

[request_fields.omg](request_fields.omg) bounds the author fields shared
by TCP and QUIC providers, checks printable ASCII and rejects mixed
preflight and GET fields. There is no method or credential selection at
this layer. The [CORS client](../../clients/cors/) decides when a
preflight is required and when to expose a response.

For an anonymous streamed GET, `valid_stream` permits one strong
printable ASCII If-None-Match value with OPTIONS authorization. A
conditional GET cannot also set a range, extra author fields or an
opaque origin. The [refresh path](../../hosted/cors/#revalidate-an-anonymous-get)
holds the exposed ETag and verifies the fresh preflight.

The `binary_put` check accepts only the `content-type` preflight name
with an empty body or an actual binary upload of 1 to 65,536 bytes.
[The browser adapter](../../hosted/cors/#send-one-binary-put) owns
the method grant and preflight sequence.

The separate Resume record carries a browser-owned Last-Event-ID for
[EventSource](../../hosted/eventsource/). TCP and QUIC share the same
UTF-8, control character, length and edge-space checks. A preflight or
ordinary GET cannot carry this identifier.

## Zstandard frame admission

[Read the prefix](zstd.omg) before starting a Zstandard content
decoder. Up to 18 bytes suffice to classify a standard frame, check
its dictionary ID and apply the 8 MiB window ceiling from RFC 8878.
The window of a single-segment frame equals its content size. A zero
size is meaningful when `known` is true. `Short` reports the required
length once the descriptor is present. `Ready` only admits the header.
The decoder must check the blocks, integrity, end of frame, any size
claim and an independent output limit. See the [inspector
provider](../../tools/inspect/inflate.omg).
