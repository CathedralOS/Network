# Query HTTP/1.1 and HTTP/2 in one pass

[Inspector](../README.md) · [Application profiles](events.md) · [Exit codes](../README.md#exit-codes)

Use `--decode web PORT` or `--decode web PORT,PORT` for cleartext traffic.
The inspector checks the client preface separately for every TCP
connection. Both versions can use the same service port. Either listed
port can carry either version. Use two distinct decimal port numbers
between 1 and 65535. If both endpoints match a service port, the first
observed sender is treated as the client.

## Try one mixed capture

The checked-in examples contain HTTP/1.1 GETs on port 38080 and
HTTP/2 POST, PUT, HEAD and GET requests on port 38084. These commands
combine two PCAPNG sections and select successful GET and PUT responses.

```sh
make inspect
editcap -F pcapng tools/inspect/fixtures/objects.pcap build/one.pcapng
gzip -dc tests/differential/http2-upload.pcap.gz >build/uploads.pcap
editcap -F pcapng build/uploads.pcap build/two.pcapng
cat build/one.pcapng build/two.pcapng >build/mixed.pcapng
build/inspect/inspect build/mixed.pcapng --decode web 38080,38084 \
    --tsv tcp.stream,web.version,web.response.request_method,web.response.status,web.request_in \
    --where 'web.response.status=200 && web.response.request_method in {GET,PUT}'
```

Expect three rows. Packet numbers refer to the combined file.

| Packet | TCP stream | HTTP version | Method | Status | Request packet |
| ---: | ---: | ---: | --- | ---: | ---: |
| 6 | 0 | 1 | GET | 200 | 4 |
| 11 | 0 | 1 | GET | 200 | 8 |
| 48 | 1 | 2 | PUT | 200 | 38 |

## Choose a field

| Field | Meaning |
| --- | --- |
| `web.version` | 1 for HTTP/1.1 or 2 for prior-knowledge HTTP/2 |
| `web.exchange_id` | One-based request ordinal in HTTP/1.1 or stream ID in HTTP/2. Use with `tcp.stream` or `flow.first` |
| `web.request`, `web.response` | Present only on the corresponding message |
| `web.request.method` | Case-sensitive method symbol, or `other` for an unrecognized token |
| `web.request.authority`, `web.request.path` | Request Host or :authority and the path, excluding query and fragment |
| `web.response.status`, `web.response.interim` | Numeric status and informational flag. HTTP/1.1 101 ends the exchange |
| `web.request_in` | Original request completion packet for HTTP/1.1, or the packet completing the opening request HEADERS for HTTP/2 |
| `web.response.request_method` | Linked request method |
| `web.response.request_authority`, `web.response.request_path` | Authority and path on a linked response |

HTTP/1.1 emits completed messages, including bodies. HTTP/2 emits
decoded request and linked status blocks on END_HEADERS. A CONTINUATION
can therefore complete a request later than the packet recorded in
`web.request_in`. DATA, trailers and resets create no extra message rows.
An early HTTP/1.1 100 Continue can precede the completed request and
lack a link. A filter runs on one row at a time.

## Filter and save results

```sh
build/inspect/inspect build/mixed.pcapng --decode web 38080,38084 \
    --values web.response.status --where 'web.response && !web.response.interim=true'
build/inspect/inspect build/mixed.pcapng --decode web 38080,38084 \
    --where 'web.response.request_path=/replace && web.response.status in {200..299}'
build/inspect/inspect build/mixed.pcapng --decode web 38080,38084 \
    --capture-flows --where 'web.response.status=404' >build/errors.pcapng
```

The first command counts five 200 responses and one 404. The second
filters by path without printing it. Authority comparisons fold ASCII
case and preserve explicit ports. Paths compare byte for byte. Only
[explicit TSV columns](events.md#filter-or-export-host-sni-and-paths)
reveal text. The [request text tables](events.md#match-responses-by-request-host-and-path)
retain a short request per connection. Both versions share 128 slots for
additional or longer requests in each [decoder group](busy.md).
HTTP/2 retains a slot through END_STREAM or reset. Exceeding the limit
returns code 4. Check the exit code before consuming results.

[Packet and flow capture](captures.md#save-whole-flows-matching-an-event)
export original bytes, potentially including private paths, credentials
and bodies from unrelated exchanges. Protect both the output and command
history. Use `--interval` for counts over time. Use the dedicated
[HTTP/1.1](events.md#query-http11-across-conversations) or
[HTTP/2](events.md#query-cleartext-http2-across-conversations) profile
for response times, body lengths and file-backed replay.

The final `web_summary` counts connections with observed requests by
version. `undecided` includes connections without a complete request.
Inspect `gap`, `invalid`, `header_errors`, `stream_errors`, `pending`
and `stream_resets` for missing or cancelled responses. The [same
ordered TCP rules](events.md#check-recent-retransmissions) apply.
Encrypted traffic, h2c upgrades and HTTP/3 are outside this profile.

## Locate failed messages

Use `--expert` to find the capture packet where the ordered decoder
first lost a sender or found a problem in an HTTP/2 frame. Run the
following on a recorded nghttpd conversation.

```sh
gzip -dc tests/differential/http2-timing.pcap.gz >build/cancel.pcap
build/inspect/inspect build/cancel.pcap --decode web 38082 --expert
build/inspect/inspect build/cancel.pcap --decode web 38082 --expert \
    --tsv tcp.stream,web.exchange_id,web.request_in,stream.detail \
    --where 'stream.reset && stream.terminal=false'
build/inspect/inspect build/cancel.pcap --decode web 38082 --expert \
    --values stream.issue
```

Frame 26 cancels HTTP/2 stream 1, whose request was in frame 14.
The reset code is 8 (CANCEL). Other streams complete independently.
A single packet can yield several `web_expert` rows. The JSON summary
counts all `findings` and the rows `selected` by your predicate.
`--tsv` omits the summary. `--values` groups the selected findings.

Each finding has an original packet number, flow, sender role
(`stream.from_client`), numeric `stream.issue` and `stream.terminal`.
Compare role and terminal flags with `=true` or `=false`. A bare
field tests presence. The category flags below occur only on matching
findings. `web.version` requires a confirmed protocol choice. The
mixed decoder suppresses speculative framing findings while it waits
for the client preface. No message text is attached to findings.
String filters and projections are rejected in this mode.

| Code | JSON issue | Category or evidence |
| --- | --- | --- |
| 2 | `sequence_gap` | `stream.expected_seq` and forward `stream.gap_bytes` |
| 3 | `overlap` | `stream.expected_seq` without a byte comparison |
| 4 | `missing_handshake` | `stream.midstream` |
| 5 | `connection_reset` | `stream.reset` |
| 6 | `truncated_segment` | `stream.truncated` |
| 7 | `invalid_framing` | `stream.invalid` |
| 8 | `unsupported_framing` | `stream.unsupported` |
| 9 | `decoder_limit` | `stream.limit` |
| 10 | `incomplete_at_fin` | `stream.partial` |
| 11 | `unpaired_response` | `stream.unpaired` |
| 12 | `conflicting_overlap` | `stream.conflict` and raw `stream.expected_seq` |
| 13 | `unverified_overlap` | `stream.unverified` and raw `stream.expected_seq` |
| 14 | `header_error` | `stream.invalid`, HPACK outcome in `stream.detail` |
| 15 | `header_limit` | `stream.limit`, HPACK outcome in `stream.detail` |
| 16 | `stream_error` | `stream.invalid` |
| 17 | `stream_limit` | `stream.limit` |
| 18 | `stream_reset` | `stream.reset`, wire error in `stream.detail` |

Codes 2–13 stop the current sender. A gap describes the ordered input
and may reflect reordering or capture loss. Verified repeats are silent.
[Retained bytes](../../../analysis/streams/README.md#retained-prefixes)
distinguish disagreement from insufficient history. A trace ending
without a FIN can leave a partial message in the summary without
proving a failure at any particular packet.

Codes 14–18 concern an individual HTTP/2 frame. A header error can
also invalidate later header decoding. Only the primary finding is
emitted for that frame. `web.exchange_id` identifies the HTTP/2 stream
and `web.request_in` points to the request when known. Framing and
header failures can include `stream.start_in`, the packet where the
message, frame or header block began. The reported packet is where
the failure became visible. These references do not identify an
offending byte or assign blame to a peer.

The same option supports [direct HTTP, TLS and DNS profiles](diagnostics.md).
See [the stable diagnostic codes](../../../analysis/streams/diagnosis.omg)
and the [TShark checks](../../../tests/differential/web-expert.mk).

## Compare completed transfers

`--transfers` emits one response row when the final reply completes.
Use it for size, latency, interval or packet export across both versions.
`--latency` implies `--transfers`. Run these on the mixed capture above.

```sh
build/inspect/inspect build/mixed.pcapng --decode web 38080,38084 \
    --transfers --tsv web.version,web.response.status,web.response.body_length,web.headers_time,web.transfer_time
build/inspect/inspect build/mixed.pcapng --decode web 38080,38084 \
    --latency --by web.response.status
build/inspect/inspect build/mixed.pcapng --decode web 38080,38084 \
    --transfers --capture-exchanges --where 'web.transfer_time>=0.01 && web.response.body_length>=8198' \
    >build/slow.pcapng
```

Expect six completed responses. The [percentile report](statistics.md#response-latency)
places the median at 7.121 ms in packet 55. The 95th and 99th percentiles
are both 46.356 ms in packet 11. The last command selects the same two
exchanges as the path example below.

| Transfer field | Meaning |
| --- | --- |
| `web.request.headers_in`, `web.response.headers_in` | Request and final response header packets |
| `web.response.body_length` | Received payload bytes excluding HTTP framing, chunk delimiters and padding, before content decoding |
| `web.headers_time` | Seconds from the request header to the final response header |
| `web.transfer_time` | Seconds from the request header to the end of the response, including trailers or a closing FIN |
| `web.headers_time_ticks`, `web.transfer_time_ticks` | Raw differences in the capture interface clock |
| `web.time_reversed` | Present if the available timestamps regress. Such transfers lack a transfer duration |

HTTP/1.1 records the packet completing each opening header. This can
precede `web.request_in` by the duration of a split upload. HTTP/2 uses
the packet completing the opening HEADERS frame on each side, as in
`http2.time`. A following CONTINUATION can finish the block later. The
response completes on END_STREAM, waiting for END_HEADERS if necessary.
These are observed wire timings, including any upload, download and
pipelined wait between the measured packets.

Use `web.response.request_method`, `web.response.request_authority` and
`web.response.request_path` on transfer rows. Packet predicates apply to
the response completion packet. The summary counts observed requests,
responses including interim statuses, completed transfers, pending
requests and HTTP/2 resets separately. Resets and incomplete replies
produce no transfer row. Completed replies with missing or reversed
clocks add to `missing` in the latency report. The ordinary message view
rejects transfer-only fields. Discover them with
`build/inspect/inspect --filters | jq 'select(.mode=="--transfers")'`.

To export just one complete body, [select an object](objects.md#export-by-transfer-filter)
with the same predicate. Use `flow.first` and `web.exchange_id` to
disambiguate requests sharing one response packet. Transfer reporting
can count [large HTTP/1.1 bodies](events.md#query-http11-across-conversations) without
retaining them. Direct object export uses
[checked ranges](objects.md#export-by-transfer-filter) from the same file.
Use `--object` for stored bytes or `--decoded` for an expanded body with
an explicit `--max-bytes` budget.

## Save exchanges across both versions

Use `--capture-exchanges` on a seekable file to include the request,
its reply and the packets carrying either body. This command extracts
the GET for `/part` and the PUT for `/replace` from the example above.

```sh
build/inspect/inspect build/mixed.pcapng --decode web 38080,38084 \
    --capture-exchanges --where 'web.response.request_path=/part || web.response.request_path=/replace' \
    >build/exchanges.pcapng
```

The result keeps both interface descriptions and 11 original packets
in capture order. A response status can select HTTP/2 DATA and trailers
that follow the matching row. **Every saved packet retains all bytes.**
This can expose full query strings, credentials and unrelated exchanges.
Use `--capture-flows` to retain the TCP handshakes, prefaces and HPACK
history that a standalone decode may need.

Both [HTTP/1.1](captures.md#save-an-http-exchange) and
[HTTP/2](captures.md#save-an-http2-exchange) indexes run during the
same two scans. Together they reserve about 6.8 MiB on Linux x86-64.
A selected HTTP/1.1 request without a final response or incomplete
HTTP/2 history, even on an unselected stream, fails with code 10
before output. A full index fails with code 4. Always check the exit
code before using the file.
