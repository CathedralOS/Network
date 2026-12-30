# List and export HTTP response objects

[Inspector guide](../README.md) · [Exit codes](../README.md#exit-codes) · [Code paths](../views/README.md)

Choose a [TCP conversation](tcp.md) with complete evidence in both directions. [Object indexing](../views/objects.omg) validates the whole exchange before selecting a response. Treat all exported bytes as untrusted data. Run commands from the Network root.

- [HTTP response objects](#http-response-objects)
- [Large HTTP transfers](#large-http-transfers)
- [HTTP/2 response objects](#http2-response-objects)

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
`content_encoding` reports gzip, deflate, br, a pair in application order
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

Use the optional Linux x86-64 build for gzip, zlib-wrapped deflate or
Brotli. Install libdeflate0 and libbrotli1. The ordinary inspector still
runs without either provider.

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

For a larger object, add `--large` on a seekable capture. Optionally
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
