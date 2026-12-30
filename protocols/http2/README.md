# HTTP/2 frame boundaries

This pure RFC 9113 reader consumes one frame at a time. Create a zeroed
State per sending direction. Call `next` after the client magic or at
the start of the server stream. Pass the direction, contiguous bytes and
the framing limit appropriate for the recipient. Without settings history,
use the 24-bit protocol ceiling and avoid claiming negotiated compliance.
Only OK advances the state. On SHORT retain the prefix and supply more
bytes. Stop on INVALID or LIMIT.

The envelope is nine bytes. Consume nine plus length on success. The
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

Run `make check-protocols/http2 check-analysis/streams` and see
[the inspector](../../tools/inspect/) for packet attribution.
