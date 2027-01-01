# List and export HTTP response objects

[Inspector guide](../README.md) · [Exit codes](../README.md#exit-codes) · [Code paths](../views/README.md)

Choose a [TCP conversation](tcp.md) with complete evidence in both directions. [Object indexing](../views/objects.omg) validates the whole exchange before selecting a response. Treat all exported bytes as untrusted data. Run commands from the Network root.

- [Export by transfer filter](#export-by-transfer-filter)
- [HTTP response objects](#http-response-objects)
- [Large HTTP transfers](#large-http-transfers)
- [HTTP/2 response objects](#http2-response-objects)

## Export by transfer filter

For a seekable file, use [mixed web transfers](web.md#compare-completed-transfers)
to locate a completed response. The same predicate can select the body
directly. The filter must match **exactly one** completed transfer.

```sh
file=tools/inspect/fixtures/http2.pcap
build/inspect/inspect "$file" --decode web 38082 --transfers \
    --tsv flow.first,web.version,web.exchange_id,web.response.status,web.response.body_length
build/inspect/inspect "$file" --decode web 38082 --object \
    --where 'flow.first=1 && web.exchange_id=15' >build/second.bin
```

Packet 10 completes two HTTP/2 responses. The selected stream is 15,
the second object in request order. The command writes seven bytes,
`second!`. The pair `flow.first` and `web.exchange_id` identifies the
transfer in that unchanged input. The first field is the original
conversation's opening packet number. The second is the one-based
HTTP/1.1 request ordinal or the HTTP/2 stream ID. Packet numbers and
flow IDs may change after editing or saving a capture subset.

On the [two-section example](web.md#try-one-mixed-capture), choose the
response by a path and minimum transfer time instead.

```sh
build/inspect/inspect build/mixed.pcapng --decode web 38080,38084 --object \
    --where 'web.response.request_path=/replace && web.transfer_time>0.01' >build/echo.bin
```

Expect 49,301 bytes. The inspector preserves any Content-Encoding and
omits HTTP framing and padding. A successful HEAD response yields zero
bytes. Body export can disclose private content. Use it only on authorized
captures, protect the output and avoid putting sensitive values in shell
history. The inspector never chooses an output path from packet contents.

`--object` implies `--transfers`. Only complete, observed responses are
eligible. Preview the transfers and check the summary for gaps, resets or
unfinished replies before drawing conclusions about missing matches.
Exit 11 means no match and 23 means more than one. Resource exhaustion
returns 4. These results withhold all bytes.

The [second pass](../views/events/web_object.omg) verifies the same file
through EOF using the [flow export checks](captures.md#save-whole-flows-matching-an-event).
A detected change returns 18. Both directions of the selected TCP
connection must be complete with no byte conflicts. The [TCP range
index](../../../analysis/tcp/#export-with-payloads-in-external-storage)
records file offsets rather than copies of the payload. It accepts
up to 1,048,576 payload observations including retransmissions and
2,147,483,647 bytes in each direction. The two [HTTP
readers](../views/large/transfer.omg) validate the whole connection,
including subsequent responses and every other stream, before writing.
Incomplete TCP evidence returns 9 and invalid HTTP returns 10.

The range index reserves 32 MiB of virtual memory. Its resident size
grows with payload observations. Up to 64 requests share the connection.
HTTP/1.1 accepts up to 64 chunks per response. HTTP/2 reserves a
16,777,224-byte frame window and keeps up to 65,536 unpadded DATA spans
from the chosen stream. These budgets apply on top of the conversation
and read-check tables.

For example, select the 1,310,720-byte response from a multiplexed
nghttpd connection.

```sh
gzip -dc tests/differential/http2-peer.pcap.gz >build/peer.pcap
build/inspect/inspect build/peer.pcap --decode web 38082 --object \
    --where 'web.response.request_path=/alpha' >build/alpha.bin
```

To decode one compressed body, use `--decoded` with the same predicate
and an optional limit *before* `--where`. Build the [optional
decoder](#decode-a-stored-representation) first. Here the Brotli-coded
HTTP/2 response decompresses to exactly 37 bytes.

```sh
build/decoded/inspect_decoded tools/inspect/fixtures/encoded-http2.pcap \
    --decode web 18289 --decoded --max-bytes 37 \
    --where 'web.response.request_path=/brotli' >build/decoded-body
```

The predicate always measures the stored bytes. The [large-object
limits](#decode-a-stored-representation) apply to filtered exports,
including the 128 MiB default expanded limit. Every layer must fit.
An insufficient budget returns 4 and writes nothing. The ordinary build
can apply the same limit to an identity representation. It returns 15
for a compressed body. The optional build returns 16 for unsupported
coding and 17 for damaged content.

A [final pass](../views/large/checked.omg) verifies all original reads
and EOF again after framing. Random access uses a single 1 MiB cache.
Each refill must match the original digest. Interleaved reads can repeat
work, particularly for distant retransmissions. Use an unchanged input.
There is no file lock. A change detected before output withholds all
bytes. A later read or write failure can leave a verified prefix.
Always check the exit code.

## HTTP response objects

List a closed HTTP/1.1 conversation and extract the second response.

```sh
file=tools/inspect/fixtures/objects.pcap
build/inspect/inspect "$file" --follow 1 --objects
build/inspect/inspect "$file" --follow 1 --object 2 >build/body.bin
```

`--objects` emits one JSON row per final response, including zero-length
bodies and error statuses. Numbers start at one. Request offsets refer to
direction A and response offsets to B. The exclusive end includes wire
framing. Length and part count describe payload bytes only. The catalog
omits names and raw header values. When Content-Encoding is present,
`content_encoding` reports gzip, deflate, br, zstd, a pair in application order
(such as `gzip, br`), identity, unsupported or conflict. Use only authorized inputs.

**`--object N` exports unredacted, untrusted bytes to standard output.**
Choose the output path yourself. Never run an exported object. This removes
chunk framing and trailers and preserves any content coding. Require
complete SYN-to-FIN coverage in both directions and successful parsing of
the entire [exchange](../../../analysis/streams/#complete-http-objects).
A late hole disqualifies even the first response. A failed write can
leave partial output. Always check the exit status.

### Large HTTP transfers

Use `--large` on an unchanged, seekable capture when the requests or
responses exceed the retained 1 MiB per direction. The examples produce
the same catalog and body as the commands above.

```sh
file=tools/inspect/fixtures/objects.pcap
build/inspect/inspect "$file" --follow 1 --large --objects
build/inspect/inspect "$file" --follow 1 --large --object 2 >build/large-body.bin
```

The [TCP index](tcp.md#large-transfers) shares its 1,048,576 payload
observations across both directions. Each direction can contain up to
2,147,483,647 bytes. The [HTTP/1.1 reader](../views/large/http.omg)
checks fixed lengths, chunk syntax, trailers, close-delimited bodies
and request pairing before exporting any object. It accepts up to 64
final responses and 64 parts per body. A gap in the last object causes
exit 9 even for `--object 1`. A malformed final chunk causes exit 10.

`--object` preserves content coding. Use `--decoded` for the expanded
representation. The [benchmark](../../../tests/benchmarks/capture/#large-http-export)
compares both exported bodies with TShark.

### Decode a stored representation

Use the optional Linux x86-64 build for gzip, zlib-wrapped deflate,
Brotli and Zstandard. Install libdeflate0, libbrotli1 and libzstd1.
The ordinary inspector still runs without compression libraries.

Zstandard supports a single standard frame with or without a declared
content size. A nonzero dictionary ID is unsupported. The HTTP window
ceiling is 8 MiB even when the requested output allowance is larger.
The provider checks frame extent and any declared content checksum
before export. Skippable frames and multiple frames are outside this
profile.

```sh
omega build --build-dir build/decoded tools/inspect/decoded.omg
file=tools/inspect/fixtures/encoded-http2.pcap
build/decoded/inspect_decoded "$file" --follow 1 --http2 --objects
build/decoded/inspect_decoded "$file" --follow 1 --http2 --decoded 3 >build/body.bin
```

For HTTP/1.1 omit `--http2`. The selected output is still untrusted.
`--decoded N` returns the original payload for identity or absent coding.
A single field can declare one or two transforms. For `gzip, br`, the
inspector removes Brotli first and then gzip. Each layer must contain a
single complete stream. The default mode allows up to 256 KiB each for
the input, intermediate and output. It rejects concatenation, trailing junk, truncated streams,
unsupported lists, duplicate declarations and coding in trailers. No
decoded bytes are written until validation succeeds. A write failure
can still leave a partial file. Use `--object N` to recover stored bytes
even if the coding is unusable.

For a larger object selected by number, add `--large` on a seekable
capture. [Transfer filters](#export-by-transfer-filter) use this same
file-backed decoder automatically. Optionally
bound the output in bytes. This example sets an 8 MiB ceiling.

```sh
build/decoded/inspect_decoded "$file" --follow 1 --large --http2 --decoded 3 --max-bytes 8388608 >build/body.bin
```

The limit defaults to 128 MiB. Acceptable limits range from 1 byte
through 512 MiB. It applies to the selected identity body too. Use
`--object` to stream a larger stored representation. For compression,
the decoder accepts up to 128 MiB of coded data. It reserves the coded
length and the full output limit in addition to the TCP index and
decoder state. A pair also reserves space for the intermediate, limited
to the smaller of the output budget and 128 MiB. Even when the final body
fits, a larger intermediate will fail. Set a smaller maximum when processing several files.
A limit or allocation failure returns 4. Invalid or incomplete coded
bytes return 17. Neither failure publishes a prefix. The capture must
stay unchanged throughout both the validation and export passes.

[Both builds](../plan.omg) use the same indexing code. The
[standard build](../build.omg) declines compression. The
[optional build](../decoded.omg) selects the [native provider](../inflate.omg).
Compare output with [TShark](../../../tests/differential/encoded.md).

## HTTP/2 response objects

```sh
build/inspect/inspect tools/inspect/fixtures/http2.pcap --follow 1 --http2 --objects
build/inspect/inspect tools/inspect/fixtures/http2.pcap --follow 1 --http2 --object 2 >build/second.bin
```

Use a cleartext, prior-knowledge HTTP/2 connection with complete TCP
evidence including both FINs. The catalog lists objects in request order.
Select by the one-based `number`. The `stream` field is the HTTP/2 stream
ID. In the example, object 2 belongs to stream 15. Catalog offsets are
direction-relative, and the response interval may overlap other streams.

Binary export concatenates the selected response's unpadded DATA payloads
in wire order. It writes no headers, trailers or filenames. Content coding
is preserved. Only extract authorized evidence and treat the output as
untrusted binary data.

The inspector checks the whole exchange before emitting the first row or
byte. Missing peers, invalid frames or HPACK, inconsistent declared
lengths, resets and unsupported HTTP semantics reject the whole catalog.
See the [HTTP/2 object profile](../../../analysis/streams/README.md#http2-object-catalog)
for limits and `--follow FIRST --full --http2` for frame diagnostics.

### Large HTTP/2 transfers

Use `--large --http2` on a seekable capture that stays unchanged during
inspection. The example reads two interleaved streams with 321 and 81
DATA frames from an [isolated peer capture](../../../tests/differential/README.md#large-http2-peer-transfer).

```sh
gzip -dc tests/differential/http2-peer.pcap.gz >build/http2-peer.pcap
build/inspect/inspect build/http2-peer.pcap --follow 1 --large --http2 --objects
build/inspect/inspect build/http2-peer.pcap --follow 1 --large --http2 --object 1 >build/alpha.bin
```

For a mixed-method example, [replay four requests on one connection](../../../tests/differential/README.md#reused-http2-connection-with-uploads).
The second response echoes all 49,301 bytes from a PUT. HEAD produces
an empty object and GET returns the stored 404 body.

```sh
gzip -dc tests/differential/http2-upload.pcap.gz >build/upload.pcap
build/inspect/inspect build/upload.pcap --decode http2 38084 --tsv http2.streamid,http2.response.request_method,http2.response.status,http2.response_bytes --where 'http2.complete=true'
build/inspect/inspect build/upload.pcap --follow 1 --large --http2 --object 2 >build/echo.bin
```

The [large TCP limits](tcp.md#large-transfers) apply across both directions.
Each direction permits 65,536 HTTP/2 frames. Up to 64 request streams
share that frame budget. The [reader](../views/large/http2.omg) reserves
one maximum-sized HTTP/2 frame buffer and stores selected DATA offsets.
It re-reads the selected payloads only after validating every stream.
`--object` preserves stored content coding. `--decoded` joins the selected
DATA bytes in stream order before decoding the complete representation.

## Decrypted TLS HTTP/1.1 and HTTP/2 objects

With caller-supplied secrets (`--keylog FILE` or PCAPNG `--dsb`), the optional
`inspect_decoded` build also catalogs and exports HTTP/1.1 and HTTP/2 response
bodies from decrypted TLS 1.2 and TLS 1.3 TCP conversations, auto-selecting
HTTP/2 when TLS ALPN negotiates `h2` (or accepting explicit `--http` / `--http2`).

```sh
build/decoded/inspect_decoded capture.pcapng --follow 1 --tls --dsb --objects
build/decoded/inspect_decoded capture.pcapng --follow 1 --tls --dsb --object 1 >build/tls-raw.bin
build/decoded/inspect_decoded capture.pcapng --follow 1 --tls --dsb --decoded 2 >build/tls-decoded.bin
```

Every TLS record in both directions is authenticated before object indexing or
decompression (`gzip`, `deflate`, `br`, `zstd`) runs. Tampered ciphertext or
missing secrets exit 19 with zero stdout bytes; out-of-range selections exit 11,
and the pure `inspect` build refuses decryption with exit 15. See
[tests/differential/tls-decrypt.mk](../../../tests/differential/tls-decrypt.mk)
for live `nginx` + OpenSSL 3 + TShark differential checks.

## HTTP/3 response objects

Use the optional `inspect_decoded` build with caller-supplied QUIC/TLS 1.3
secrets (`--keylog FILE` or PCAPNG `--dsb`) to list or export HTTP/3 response
bodies over decrypted QUIC 1-RTT streams.

```sh
build/decoded/inspect_decoded capture.pcapng --decode http3 443 --decrypt --dsb --objects
build/decoded/inspect_decoded capture.pcapng --decode http3 443 --decrypt --dsb --object 1 >build/h3-raw.bin
build/decoded/inspect_decoded capture.pcapng --decode http3 443 --decrypt --dsb --decoded 2 >build/h3-decoded.bin
```

`--objects` emits one `http3_object` JSONL row per observed final response
(`number`, `connection`, `stream`, `status`, `length`, `parts`, `complete`,
and optional `method`, `content_encoding`, and `content_type`), preserving
partial evidence (`complete: false`) for unfinished streams. `--object N`
and `--decoded N` validate the selected response and refuse incomplete streams
(exit 9), malformed HTTP/3 exchanges (exit 10), out-of-range numbers (exit 11),
unsupported or conflicting content coding (exit 16), corrupt compressed streams
(exit 17), missing secrets or AEAD failures (exit 19), and overflow beyond the
256 KiB / 32-object OS-paged workspace (exit 4) with zero bytes on standard
output. The pure `inspect` build refuses decryption with exit 15. See
[tests/differential/http3-decrypt.mk](../../../tests/differential/http3-decrypt.mk)
for synthetic and live `aioquic` DSB differential checks against TShark.
