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

Run `make check-protocols/http2 check-analysis/streams` and see
[the inspector](../../tools/inspect/) for packet attribution.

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
