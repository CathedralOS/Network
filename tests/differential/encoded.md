# Compressed HTTP object comparison

Run `make inspect`, then `make -f tests/differential/encoded.mk` from the
repository root with the release Omega compiler, jq, TShark, libdeflate0
and libbrotli1. This check uses stored packets and opens no connections.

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
