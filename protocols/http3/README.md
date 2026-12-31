# HTTP/3 stream bytes

Use `network_http3_wire` for contiguous bytes from an authorized endpoint
or a stream recording. For live HTTPS use the [hosted client](../../hosted/http3/).
For encrypted UDP captures start at [QUIC](../quic/). This package has
no access to sockets, TLS state or a clock.

## Read an exchange

1. Keep each stream direction separate. On unidirectional streams
   [stream.read](stream.omg) consumes the type and optional push ID.
   Only control and push streams continue with HTTP/3 frames. Keep
   encoder, decoder and extension stream bytes separate. Bidirectional
   request streams begin directly with frames.
2. Start a zeroed [frame.State](frame.omg) per direction. Call
   `frame.next` with the direction, remaining bytes and a maximum
   frame payload size. Advance by `extent` only on `Complete`. On
   `Short` retain the prefix and append more bytes. A known extent can
   exceed the supplied slice. Stop on `Invalid` or `Limit`. Use
   `frame.read` for envelope inspection without stream state.
3. Offsets are relative to the supplied frame. The payload occupies
   `prefix..extent`. For PUSH_PROMISE skip another `value_width`
   octets before reading the field section. For SETTINGS see
   [settings.List](settings.omg). Parameter offsets are relative to
   the SETTINGS payload. Unknown settings keep their original IDs.
4. Call [qpack.decode](qpack.omg) with one complete field section.
   On `Complete` each name occupies `start..middle` and each value
   `middle..end` of the decoded block. The original representation
   occupies `offset..offset+length` in the encoded input. Static table
   index zero is valid. Inspect the form before using the index.
   Protect both buffers as private. Failure clears counts, without
   erasing the underlying storage.

[write.frame](write.omg) emits the shortest legal QUIC integers and
copies an opaque payload. Zero indicates refusal without modifying
the destination. The caller supplies the stream prefix and owns
frame placement and transmission.

## Limits

The reader checks control stream placement, the first SETTINGS frame,
duplicate parameters, reserved types, basic DATA ordering, and
monotonic GOAWAY and MAX_PUSH_ID. It retains up to 64 settings.
It accepts non-minimal QUIC integers. Unknown frame types are skipped
by their declared extent after the required initial SETTINGS on control
streams. The enum case IDs are for serialization. Use the separate
type codes for wire values.

The static QPACK decoder ([qpack.omg](qpack.omg)) supports all 99 static entries,
indexed names, literal names and values, never-index markers and RFC 7541 Huffman
strings (limits: 128 fields, 16 KiB each of encoded and decoded storage, 32-bit
prefixed integers; a nonzero Required Insert Count returns `Dynamic`). For full
RFC 9204 dynamic table support, [qpack_dynamic.omg](qpack_dynamic.omg) provides
a bounded, formally verified `DynamicTable` (up to 16 KiB / 256 live entries with
in-place compaction and eviction bounds), `feed_encoder` for all four QPACK
encoder stream instructions (Set Dynamic Table Capacity, Insert With Name
Reference, Insert With Literal Name, Duplicate, with `Short` support across split
QUIC STREAM frames), and `decode_section` for Required Insert Count unwrapping,
signed Delta Base, relative and post-base dynamic field lines, and `Blocked`
signaling when `RIC > insert_count`. The [hosted provider](../../hosted/http3/)
handles live connection scheduling and transmission.

## Verification

Run `make check-protocols/http3` and
`make -f tests/http3/Makefile frames` from the repository root.
The [independent peer](../../tests/http3/frames/main.omg) uses
libnghttp3.so.9 in memory on Linux x86-64. It supplies a real client
control stream and reads a server SETTINGS frame. Both readers reject
reserved HTTP/2 setting 4. In a local comparison libnghttp3 1.8.0
accepted setting 7 repeated with values 0 and 1. This reader rejects
duplicates, including a repeated ID with a different integer width.
The [field tests](tests.omg) include a request and response encoded
by pylsqpack 0.3.18.
