# Server-sent event stream

[stream.omg](stream.omg) incrementally decodes the WHATWG
[event stream format](https://html.spec.whatwg.org/multipage/server-sent-events.html#event-stream-interpretation).
It consumes decoded entity bytes. HTTP, content coding, clocks, retry
policy and application authority stay outside this package.

Start with a zeroed Stream. Call `feed(@mutable state, bytes, eof)` and
advance by exactly `consumed` bytes.

- **MORE** consumed the chunk. Retain state for the next chunk.
- **EVENT** exposes one complete event until the next call. Read
  `state.event.kind[..kind_length]`, `payload[..length]` and
  `id.bytes[..id.length]`. A missing or empty event type means
  `message`. An empty data field still dispatches an event. Continue
  with the unconsumed suffix, including after a CR split from LF.
- **END** discards a final record without its blank-line terminator.
  If EVENT occurs at the end of the last chunk, call again with an
  empty slice and eof true. END persists until `reconnect`.
- **LIMIT** stops the decoder. Discard the partial event. A new
  connection requires an explicit reset or fresh stream.

The decoder strips one initial UTF-8 BOM, accepts CR, LF and CRLF,
preserves valid UTF-8 bytes and replaces malformed sequences with
U+FFFD. Unknown fields and comments are ignored. It removes one optional
space after the first colon. Multiple data lines join with LF. NUL in
an id field causes that field to be ignored. A blank record commits the
latest id even without data. `reconnect` retains only the committed id
and the last valid retry hint. A digits-only retry field is measured in
milliseconds and saturates at 4294967295. The caller bounds actual waits.

The raw line limit is 4096 bytes excluding the line ending. Decoded data
is bounded to 8192 bytes per event, the type to 256 bytes and the id to
1024 bytes. Values are byte spans, never NUL-terminated strings. A Stream
and all copies of its events can contain sensitive application data.

Run `make check-protocols/sse` to compare native and Psi results. The
[tests](tests.omg) exercise all byte boundaries within a multilingual
record, mixed line endings, invalid UTF-8, partial EOF, resume IDs and
size limits. The [EventSource client](../../clients/eventsource/)
includes optional queueing and reconnect scheduling.
