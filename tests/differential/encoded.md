# Compressed HTTP object comparison

Run `make inspect`, then `make -f tests/differential/encoded.mk` from the
repository root with the release Omega compiler, jq, TShark, libdeflate0,
libbrotli1 and libzstd1. This check uses stored packets and opens no connections.

The [HTTP/1.1 capture](../../tools/inspect/fixtures/encoded-http.pcap)
contains nine requests on one connection. The
[HTTP/2 capture](../../tools/inspect/fixtures/encoded-http2.pcap)
contains three requests on streams 1, 3 and 5. Both were recorded on
loopback inside a fresh Linux network namespace, with no external routes.
The server was nginx 1.26.3. curl 8.14.1 used HTTP/1.1 on port 18288.
nghttp 1.64.0 used cleartext HTTP/2 with no priority dependencies on
port 18289. tcpdump recorded 26 and 21 packets with zero reported drops.
Preserve the original loopback checksums.

The source was the ASCII line `One response, two protocol versions.`
with a final LF. Serve static files under the following paths, in order.
Use a matching Content-Encoding field unless indicated. These examples
exercise strict export even when a reader can recover some content.

| Number | Path | Stored bytes or construction | Decoded result |
| --- | --- | --- | --- |
| 1 | /gzip | gzip -n, 56 bytes | Original line |
| 2 | /deflate | zlib wrapper, 44 bytes | Original line |
| 3 | /brotli | Brotli, 35 bytes, coding br | Original line |
| 4 | /short | gzip without the last two bytes | Invalid |
| 5 | /double | Two complete copies of /gzip | Invalid |
| 6 | /extra | /brotli followed by the line | Invalid |
| 7 | /oversize | gzip of 262145 zero bytes | Limit |
| 8 | /ambiguous | /gzip with separate gzip and br fields | Conflict |
| 9 | /mismatch | /deflate marked gzip | Invalid |

For 1 through 3 on both protocols the reference is TShark's
`--export-objects http` and the independently specified line. Compare
stored bytes with the plain inspector too. For 4 through 9 check
the refusal code, zero output and continued access to raw bytes.
These are local export policies. On this fixture TShark also wrote
37 bytes for /short, /double and /mismatch and expanded /oversize.
We do not require the two tools to handle malformed data identically.

## Filtered exports

The [mixed export check](web-decoded.mk) joins these two captures with
both [two-layer fixtures](#two-layers). One predicate selects a response
by protocol and path. The 24 successful cases cover both HTTP versions
and all one- and two-layer combinations. A 37-byte output fails at 36.
A 37-byte result with a 56-byte intermediate fails at 55. Malformed
suffixes, ambiguous requests, unsupported lists and missing decoder
support must produce no bytes. The [ordinary inspector checks](web-object.mk)
also exercise exact identity limits, invalid arguments, conflicting
retransmissions and a damaged later response.

## Large objects from live peers

Run the following after the offline checks. This requires Linux user
and network namespaces, iproute2, nginx with HTTP/2, nghttp, curl,
gzip, pigz, brotli and TShark. Set `NGINX_BIN` for a local executable.

```sh
make -f tests/differential/large-coded.mk live
```

The [fixture](large-coded.mk) runs the Network recorder and both
protocol clients inside a fresh namespace containing only loopback.
The source is a sequence of decimal numbers from 1 to 400000, each
followed by LF. nginx serves three coded copies on each connection.
Compare the stored body to the compressor output, TShark's export to
the generated source and the decoded body to TShark. Repeat these
checks using both `--follow 1 --large` and `--decode web PORT` with
a request path predicate. A one-byte shortfall must exit 4 with empty
stdout.

A run with nginx 1.26.3, nghttp 1.64.0 and TShark 4.4.19 recorded
176 HTTP/1.1 connection packets and 268 HTTP/2 connection packets.
Both capture summaries reported zero drops. All six decoded exports
matched the 2688895-byte source. Coded sizes were 853659 bytes for
gzip, 841953 for deflate and 489798 for Brotli. The HTTP/2 responses
spanned 118, 118 and 65 nonempty DATA parts respectively. Packet and
part counts depend on scheduling.

A separate replay of 274 recorded HTTP/2 packets included a 4,813-byte
retransmission at packet 259. The shared history recognized all repeated
bytes. The three HTTP/2 transfers completed in stream order 5, 1, 3
and all three filtered decoded bodies matched TShark.

## Two layers

The [pair checks](coding-pairs.mk) run offline as part of `encoded.mk`.
Use `make -f tests/differential/coding-pairs.mk live` to repeat the
experiment in a fresh loopback namespace. Use the same prerequisites as
the large-object test plus zstd and curl with HTTP/2, zlib, Brotli and
Zstandard. The recipe retains fresh captures in the build directory.

Each connection carries 28 responses. The first 16 apply each ordered
pair of gzip, zlib-wrapped deflate, Brotli and Zstandard to the original
37-byte line. The next three have a truncated inner gzip stream, a
reversed label and a three-element list. Response three has a 56-byte
gzip intermediate. The larger mode must refuse a 55-byte limit even
though the final representation would fit.

Responses 20–28 cover single Zstandard frames, truncation, trailing
bytes, a dictionary identifier, an excessive window, checksum damage,
concatenation, a missing optional content size and empty content.
Match output with the same source validated with `zstd -dc`. Check
empty stdout on refusal and continued access to the stored bytes.

nginx 1.26.3 and curl 8.14.1 produced 64 and 124 packets in the stored
HTTP/1.1 and HTTP/2 traces with no reported drops. After capture, curl
with `--compressed` independently recovered all 16 pairs on both
protocols. Both inspector modes matched the source in all 64 checks.
With these inputs TShark 4.4.19 `--export-objects http` produced no
HTTP/1.1 files and 28 HTTP/2 files, none of them 37 bytes, with
`-d tcp.port==18288,http -d tcp.port==18289,http2`. Use the source and
curl as the references for this test.
