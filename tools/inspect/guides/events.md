# Query events across TCP conversations

[Inspector guide](../README.md) · [Exit codes](../README.md#exit-codes) · [Code paths](../views/README.md)

Use `--decode NAME PORT` to decode one protocol across matching conversations before filtering. Use [the web profile](web.md) to query HTTP/1.1 and HTTP/2 in the same scan. The [event adapters](../views/events/README.md) track each sender and emit a row for each completed event. Run commands from the Network root.

Use [a service timeline](timeline.md) for several applications and TCP control packets in one pass.

For UDP, see [QUIC connection attempts](quic.md) and
[DNS questions and response times](statistics.md#dns-questions-and-response-times).

Use [`--tcp` or `--decode tcp PORT`](tcp.md#tcp-segments-across-conversations)
for ACKs and receive windows in capture order. Payload replay cannot
recover original segment order, repeated bytes or ACK-only packets.

- [Diagnose stream failures, TLS alerts and ambiguous DNS](diagnostics.md)
- [Save the completing packets](captures.md#save-packets-that-complete-matching-events)
- [Count selected events over time](intervals.md#event-intervals)
- [Inspect services in busy captures](#inspect-services-in-busy-captures)
- [Start without a captured handshake](#start-without-a-captured-handshake)
- [Decode out-of-order TCP traffic](reordering.md)
- [Check recent retransmissions](#check-recent-retransmissions)
- [Replay a complete flow](#replay-a-complete-flow)
- [Filter or export Host, SNI and paths](#filter-or-export-host-sni-and-paths)
- [Query HTTP/1.1 across conversations](#query-http11-across-conversations)
- [Query server-sent events](#query-server-sent-events)
- [Query cleartext HTTP/2 across conversations](#query-cleartext-http2-across-conversations)
- [Follow concurrent HTTP/2 responses](#follow-concurrent-http2-responses)
- [Follow native Git v2 packet lines](git.md)
- [Inspect RESP2 commands and nested replies](resp.md)
- [Query TLS across conversations](#query-tls-across-conversations)
- [Time the first TLS response](#time-the-first-tls-response)
- [Diagnose visible TLS alerts](#diagnose-visible-tls-alerts)
- [Query CONNECT and TLS](#query-connect-and-tls)
- [Query DNS over TCP across conversations](#query-dns-over-tcp-across-conversations)
- [Query MQTT 3.1.1 across conversations](#query-mqtt-311-across-conversations)
- [Query MQTT 5](#query-mqtt-5)
- [Match MQTT replies](#match-mqtt-replies)
- [Trace WebSockets across HTTP/2 tunnels](websocket2.md)
- [Query WebSocket frames across conversations](#query-websocket-frames-across-conversations)

## Inspect services in busy captures

By default the first 4,096 TCP and UDP conversations share the global
index. Traffic on unrelated ports still consumes entries, preserving
`tcp.stream`, `udp.stream` and `flow.first`. If a target service appears
late, put `--flows N` before `--where` to size this index from 1 through
1,048,576 conversations.

```sh
make -f tests/differential/Makefile application-flows
capture=build/differential/application-flows/combined
build/inspect/inspect "$capture" --decode mqtt 19883 --tsv tcp.stream,mqtt.msgtype,mqtt.len --flows 4098 --where 'flow.first=4098'
build/inspect/inspect "$capture" --timeline mqtt:19883 --stats --flows 4098
```

After 4,097 unrelated connections the MQTT session retains TCP rank
4,097. It contributes 23 MQTT events from 35 packets. `--flows` applies
to application rows, TSV, values, intervals, latency, diagnostic reports,
service timelines and [whole-flow export](captures.md#save-whole-flows-matching-an-event).
Other application capture exports, direct web objects, DNS fallback,
QUIC attempt lists and single-flow replay keep separate limits.

By default up to 4,096 matching conversations receive decoder storage
in first-seen order **before** filtering. Use [`--decoders N`](busy.md)
for up to 65,536 service conversations. The timeline
shares these slots across its bindings. Slots remain assigned through EOF.
Independent protocol budgets still apply. The JSON summary for a custom
size reports `flow_capacity`, `decoder_capacity`, the number of eligible
flows without decoder slots (`decoder_skipped_conversations`) and their
packet count (`decoder_skipped_packets`). `untracked` counts packets that
could not enter the global index. Either omission returns exit 4, even
for TSV. Check the exit code before trusting a partial result.

The flow index grows with `N`. The [million-flow benchmark](../../../tests/benchmarks/capture/README.md#application-selection-at-scale)
uses a 4 MiB stack and a pipe.

## Start without a captured handshake

A rotated capture may start with an existing TCP connection. By default,
a sender without an observed SYN stops at the first payload. If the
capture starts on a message boundary, try `--midstream` with one explicit
`--decode` profile. **Treat each inferred start as uncertain.** Earlier
bytes could have supplied framing, requests or connection state.

After `make inspect`, prepare [recordings with the handshake removed](../../../tests/differential/midstream.mk)
and compare them with TShark.

```sh
make -f tests/differential/Makefile midstream
capture=build/differential/midstream/http
build/inspect/inspect "$capture" --decode http 38080
build/inspect/inspect "$capture" --decode http 38080 --midstream
build/inspect/inspect "$capture" --decode http 38080 \
  --tsv http.request.method,http.response.code,http.request_in \
  --midstream --where 'http.response'
```

The default summary shows two `midstream` directions without messages.
With explicit starts, the first response appears at packet 4. Its
`midstream_start=4` identifies the first server payload. Its
`midstream_peer_start=2` identifies the first client payload. Packet 2
also completes the first visible GET. Pairing uses the visible exchange
order. An earlier unseen request could change the association.

| Profile | What the first visible bytes must support |
| --- | --- |
| `http` | A valid HTTP/1 request or a response to an observed request. An unpaired response stops that sender. |
| `dns` | A TCP length prefix followed by a valid DNS message. Even a one-byte split prefix can start the sequence. |
| `tls` | A complete record header and declared body. On an inferred direction, only envelope fields are available. Hello, certificate and clear alert interpretation stay disabled. |

The parser starts at byte zero of the first fully captured, nonempty
ACK segment without SYN or RST. Empty ACKs never supply an origin.
A message can span segments. The parser never scans forward for a
plausible start or restarts after a gap. A late segment preceding this
start remains outside the verified history. [Reordering](reordering.md)
can fill later gaps. Use the option order `--reassemble --midstream
--reorder --decoders N --flows M --where EXPR` after the TSV field
list, omitting any options you do not need.

Only JSON and TSV event rows support this mode. It cannot drive
object, capture or aggregate exports. TSV includes
`packet`, `midstream_start`, `midstream_peer_start` and `reorder_source`
before the selected fields. Blank cells and omitted JSON markers mean
no inferred origin was used for that direction as of this event.
An observed SYN in one direction says nothing about the other.
`midstream_origins` counts candidate directions before filtering and
`midstream_first` identifies the first candidate, even if validation
later fails. `midstream` still counts directions refused by the strict
TCP checks. Partial framing, unpaired responses, disputed bytes,
truncation and gaps cause exit 9 even if every row was filtered out.
Prior rows remain visible. Budget exhaustion takes precedence with exit 4.

## Check recent retransmissions

```sh
build/inspect/inspect tests/cathedral_http/exchange.pcap --decode http 18181
```

Packet 18 completes a response. Packet 20 repeats those 65 payload
bytes and the FIN already seen on packet 19. The response appears once.
The summary includes `duplicate_segments=1`, `verified_repeat_bytes=65`
and `overlap=0`.

Capture-order TCP application decoders remember the latest 4,096
contiguous payload bytes per sender. A [shared history](../../../analysis/streams/recent_segments.omg)
also holds the 32 most recent newly accepted payloads per
[decoder group](busy.md), up to 65,535 bytes each. This covers larger segments such as those
observed on loopback. When all bytes match, a full repeat produces no
extra event. A repeated prefix followed by new bytes
contributes only the suffix. The final event still points to the
original completion packet, and packet predicates see the entire frame.

If the scan encountered an earlier payload sequence number, check the
JSON summary before relying on projected results.

| Counter | Observation |
| --- | --- |
| `duplicate_segments` | Fully repeated payload with no new data or FIN |
| `overlapping_prefixes` | Repeated bytes followed by new data or a new FIN |
| `verified_repeat_bytes` | Matching byte count across both cases |
| `conflicting_repeats` | Bytes disagree, FIN precedes known data or data crosses a known FIN |
| `unverified_repeats` | Some of the repeated bytes are no longer retained |

By default a conflict or unknown overlap stops that sender. Earlier
observations remain visible. To wait for missing TCP bytes in application
reports, add [`--reorder`](reordering.md) before `--flows` or `--where`.
These counts concern payload observed during the scan. They cannot
determine why a peer sent the same bytes again. Use
[full replay](#replay-a-complete-flow) to verify an entire conversation
or recover out-of-order data. Use [TCP analysis](tcp.md) for individual
segments and ACK evidence.

The first pass reserves about 32 MiB for full windows, 2 MiB for
[short prefixes](busy.md), 2 MiB for shared payloads and additional
bookkeeping per group of 8,192 senders. Other
flows can evict a shared slot without erasing the per-sender tail. A
disagreement in that tail remains a conflict even when the beginning
of an overlap is missing. The allocation is released before any export
replay. Binary exchange selection still copies original packets including
repeated data inside a matched message's packet range.

## Replay a complete flow

Use `--follow FIRST --large --decode NAME` to query a single TCP flow in
sequence order, including out-of-order segments and exact retransmissions.
Choose the first packet number from `--conversations`. The first sender
is the client. Supply `tls`, `proxy`, `http`, `http2`, `dns`, `mqtt`, `mqtt5`, `resp`, `git`,
`sse` or `websocket` without a port. Each protocol uses the event fields below. HTTP/1.1
has a separate limit on complete exchanges in this mode.

```sh
build/inspect/inspect tools/inspect/fixtures/hello.pcap --conversations
build/inspect/inspect tools/inspect/fixtures/hello.pcap --follow 14 --large --decode tls --tsv tcp.stream,tls.handshake.type --where 'flow.first=14 && tcp.stream=1 && tls.handshake.type in {1,2}'
build/inspect/inspect tests/differential/mqtt.pcap --follow 1 --large --decode mqtt --values mqtt.qos --where 'mqtt.topic="local/data"'
```

The TLS query reports a ClientHello in packet 17 and a ServerHello in
packet 19. To isolate a single HTTP/2 response within a TCP flow, unpack
the [peer capture](../../../tests/differential/http2-peer.pcap.gz) and
select the 321 DATA frames belonging to HTTP/2 stream 1.

```sh
gzip -dc tests/differential/http2-peer.pcap.gz >build/peer.pcap
build/inspect/inspect build/peer.pcap --follow 1 --large --decode http2 --tsv tcp.stream,http2.streamid,http2.data.length --where 'flow.first=1 && flow.reverse=true && http2.streamid=1 && http2.type=0'
```

Both directions must pass the [large transfer checks](tcp.md#large-transfers)
from SYN through FIN before output starts. The input must stay unchanged
and seekable. The 1,048,576 payload segment limit includes both directions
and retransmissions. On Linux x86-64 the frame metadata reserves 96 MiB
of virtual memory in addition to 32 MiB for TCP ranges. Only populated
pages need resident memory. See the [measured workload](../../../tests/benchmarks/capture/README.md#large-event-queries).

Packet fields, timestamps and `frame.contains` refer to the original
packet supplying the final byte of the event. Each decoding pass visits each
payload byte once. Earlier sequence offsets take precedence in matching
overlaps, with capture order breaking ties. Between directions the
earlier ready packet advances first. A start packet may therefore have
a **higher** number than its end packet. Counts use event order for
`first_packet` and `last_packet`.

After the 4,096-entry conversation table fills, a selected flow can
still be decoded by its first packet. When its global rank is unknown,
`tcp.stream` is absent from JSON, blank in TSV and missing in filters.
Use `flow.first` and `flow.reverse` for selection in this case.

### Replay complete RESP2 messages and Git packet lines

Use [RESP2](resp.md) and [Git v2](git.md) on known cleartext connections.
For both profiles a silent decoding pass checks all payloads through
both FINs. Only then does a second pass emit filtered rows or a TSV
heading. Each pass retains a sender cursor for each direction and reads
from the unchanged capture. There is no whole-message buffer. A sender
can close without sending any messages.

A gap or conflicting retransmission returns exit 9. A malformed,
unsupported or incomplete message returns exit 20, including one after
the last selected event. Decoder size limits return exit 4. A valid message
stream can still carry an application error. Capture-wide
`--decode NAME PORT` can still show earlier events and summarize each
direction if a stream stops mid-message.

### HTTP/1.1 replay

The [HTTP object reader](objects.md#large-http-transfers) can skip verified
body ranges while preserving lengths, chunk framing, interim statuses,
and the request paired with each reply. It validates the entire exchange
before printing a row or TSV heading. This mode accepts 64 pairs with up
to eight interim responses per pair. An upgrade, successful CONNECT,
malformed framing or unmatched message returns exit 10. The server FIN
supplies packet fields for a close-delimited reply.

```sh
build/inspect/inspect tests/cathedral_http/exchange.pcap --follow 13 --large --decode http --tsv http.request.method,http.response.code,http.request_in,http.content_length
build/inspect/inspect tools/inspect/fixtures/objects.pcap --follow 1 --large --decode http --tsv http.host,http.request.uri.path --where 'http.request.uri.path=/part'
```

The first capture includes a retransmitted reply. Expect one GET in packet
16 and one response in packet 18. For an example with two responses of at least
2 MiB, build the [large HTTP fixture](../../../tests/benchmarks/capture/README.md#large-http-export).

```sh
make -f tests/benchmarks/capture/Makefile long-http
build/inspect/inspect build/bulk-http.pcap --follow 1 --large --decode http --where 'flow.first=1 && flow.reverse=true && http.body_length>2097152 && http.chunked=true'
```

Only the second reply matches. Packet 263 completes the 2,097,157-byte
body requested in packet 133. The first reply is exactly 2 MiB.

## Filter or export Host, SNI and paths

```sh
build/inspect/inspect tools/inspect/fixtures/hello.pcap --decode tls 38443 --where 'tls.handshake.extensions_server_name=="fixture.test"'
build/inspect/inspect tools/inspect/fixtures/objects.pcap --decode http 38080 --tsv http.host,http.request.uri.path --where 'http.request.uri.path!=/part'
```

Use `contains`, `startswith` and `endswith` with a quoted literal to
select decoded strings, including those split across packets.

```sh
build/inspect/inspect tools/inspect/fixtures/objects.pcap --decode http 38080 --where 'http.host startswith "127." and http.request.uri.path endswith "art"'
build/inspect/inspect tests/differential/mqtt.pcap --decode mqtt 19883 --where 'mqtt.topic contains "/data"'
```

These three HTTP and TLS fields have `sensitive:true` in `--filters`. A predicate
can use them without exporting their contents. JSON Lines never emits
them. Explicit TSV columns reveal the observed strings. Use this on
authorized captures and protect the output and command history. Host
names and paths may identify people or contain secrets.

SNI is the visible ClientHello name. HTTP Host preserves an explicit
port. Both compare with ASCII case folding. Path comparison is exact,
with percent escapes preserved. Paths include the leading slash and
exclude query strings and fragments. An absent field produces an empty
cell. See [string predicates](../../../analysis/query/README.md#sensitive-string-predicates)
for quoting, operator rules and search limits.

The TSV encoding uses `\xHH` byte escapes for whitespace, control and
non-ASCII bytes, quotes, backslashes and a leading `=`, `+`, `-` or
`@`. This keeps each value in a single cell. [The TSV writer](../views/payloads.omg)
streams long escaped values through a 16 KiB buffer. A write error can
leave a partial row. Check the exit code and treat the result as untrusted.

## Query HTTP/1.1 across conversations

```sh
build/inspect/inspect tools/inspect/fixtures/objects.pcap --decode http 38080 --tsv tcp.stream,http.request.method,http.response.code,http.request_in,http.body_length
build/inspect/inspect tools/inspect/fixtures/objects.pcap --decode http 38080 --where 'http.response.request_method=="GET" && http.chunked=true'
```

`--decode http PORT` treats the chosen port as the server endpoint.
Use distinct client and server ports. HTTP uses the same TCP continuity
and packet numbering rules as [TLS](#query-tls-across-conversations).
Each complete request or response produces one event. A close-delimited
body completes on the server FIN. TCP data following a successful CONNECT
or 101 response belongs to the next protocol and ends HTTP inspection.

Discover columns with `--filters` under `"scope":"http"`. Use
`http.request` and `http.response` to select either side. Method comparisons
are case-sensitive. Known methods use constant names such as `GET`,
`HEAD` and `POST`. The `other` symbol covers unrecognized tokens. A
response can match the paired `http.response.request_method` and the
`http.request_in` completion packet. Request numbers start at one per
connection. An interim response preserves the request number. For an
early 100 Continue, `http.request_in` is absent until the request completes.

### Find slow responses

```sh
build/inspect/inspect tools/inspect/fixtures/objects.pcap --decode http 38080 --tsv tcp.stream,http.request_in,http.time --where 'http.time >= 0.046'
build/inspect/inspect tests/cathedral_http/exchange.pcap --follow 13 --large --decode http --tsv http.request_in,http.time
```

The first command selects packet 11, whose response completed 46.356 ms
after request 8. The second reports 3.973 ms from request 16 to response
18 despite a later retransmission. `http.time` is elapsed seconds between
the two completion packets, so a slow body transfer counts toward the
delay. An interim response can have its own measurement after a completed
request. A response seen before request completion, an untimed packet
or a backward clock leaves the duration absent. Zero is a valid delay.

TSV and JSON preserve decimal precision, with JSON quoting the seconds.
Use `--values http.time_ticks` to count raw tick differences. Include
`frame.resolution` when exporting ticks from captures with several clocks.
Use [`--latency`](statistics.md#response-latency) to compare final
response times across flows and clock resolutions.

### Match responses by request Host and path

```sh
build/inspect/inspect tools/inspect/fixtures/objects.pcap --decode http 38080 --latency --where 'http.response.request_path=/part'
build/inspect/inspect tools/inspect/fixtures/objects.pcap --decode http 38080 --tsv http.request_in,http.response.code,http.response.request_host,http.response.request_path --where http.response
```

The first command measures the final response at packet 11 without
printing the path. The second reveals Host and path in escaped TSV
columns. The same predicates work with `--capture-exchanges` and
`--follow 1 --large --decode http`. A capture export contains complete
packets, including sensitive data omitted from text output.

The [Host and path rules](#filter-or-export-host-sni-and-paths) apply.
Request rows keep `http.host` and `http.request.uri.path`. A response
can borrow these bytes only when `http.request_in` is known. If several
requests finish in one packet, the connection and request number
identify the right one. An early 100 Continue can lack this link until
the request body completes. A linked 103 and the subsequent final
response both carry the request fields. Status 101 ends HTTP pairing.

Only predicates or TSV columns that mention these response fields
enable request retention during capture-order scans. Each connection
has room for one short request. Its selected Host and path may total
up to 256 bytes. Longer values and additional requests on the same
connection compete for 128 shared full-size slots per [decoder group](busy.md).
The two tables together reserve about 3.2 MiB per group. Each slot
retains only the requested values. A final response, server
FIN or terminal response error releases it. File-backed `--large`
replay reads the linked request from its verified spans instead.

When the slots fill, existing entries stay in place. The scan exits 4.
`http_summary.request_text_limits` counts requests that could not be
saved. `omitted_responses` counts linked responses skipped because
their request bytes were unavailable. Even a negated expression
cannot select these responses. Check the exit code before using TSV.

### Message lengths and limits

`http.length` includes all framing. `http.header_length` includes the
terminating blank line. `http.content_length` is the declared field
when present. `http.body_length` counts payload bytes without chunk
boundaries or trailers. `http.field_count` includes trailers. A HEAD
response can declare a nonzero length while carrying no body. No raw
URLs, unknown method tokens or message bodies are exported. Host and path require the explicit TSV columns above.

JSON Lines ends with `http_summary`. Check `pending` for requests
without final responses, `unpaired` for responses lacking request
context, and `handoff` for directions that switched protocols. Counts
include all observed messages before filtering. TSV contains only
the selected message rows.

This profile uses the [strict HTTP/1.1 parser](../../../protocols/http/).
It supports eight outstanding completed requests per connection, 24
active message slots across all flows, and 32 KiB per opening header
section. [Ordered framing](../../../protocols/http/#framing-ordered-segments)
adds 8,194 bytes per slot (about 192 KiB in total), regardless of body
length. The maximum observed extent per message is 2,147,483,647 bytes
with up to 64 data chunks and 64 fields including trailers.
A resource limit ends that direction and causes exit 4. A
response before a completed request requires validated request headers
and an informational status. Traffic is never decrypted.

## Query server-sent events

Use `--decode sse PORT` on a cleartext EventSource capture or include
`sse:PORT` in a [service timeline](timeline.md#trace-server-sent-events). It reports
each event at the packet containing its blank line. This works while the
HTTP response is still open. Try the [nginx fixture](../../../tests/differential/sse-peer.pcap.gz)
to see which events share a retry hint, then explicitly export their
potentially sensitive event types, IDs and data.

```sh
gzip -dc tests/differential/sse-peer.pcap.gz > build/sse-peer.pcap
build/inspect/inspect build/sse-peer.pcap --decode sse 18181 --where 'sse.retry_ms=150'
build/inspect/inspect build/sse-peer.pcap --decode sse 18181 --tsv tcp.stream,sse.number,sse.event,sse.id,sse.data_length,sse.retry_ms
build/inspect/inspect build/sse-peer.pcap --decode sse 18181 --tsv sse.id,sse.data --where 'sse.data=left\x0aright'
build/inspect/inspect build/sse-peer.pcap --follow 1 --large --decode sse --where 'sse.event=message && sse.id=second'
```

Packets 6 and 12 dispatch `progress` and `message` with a 150 ms retry
hint. The next connection dispatches `complete`. The third receives
HTTP 204 and stops. The final `sse_summary` counts three events, 24 data
bytes, two ended streams, one discarded tail and one terminal 204.
An unfinished capture can already contain useful events. Check `open`,
`ended` and the error counters before interpreting a missing event.

| Field | Meaning |
| --- | --- |
| `sse.number` | Event number starting at one per connection |
| `sse.request_in`, `sse.response_in` | Packets that completed the GET and 200 response headers |
| `sse.end_offset` | Entity bytes consumed through the blank line, including comments and metadata, excluding HTTP framing. A CR terminates the line before any optional LF |
| `sse.data_length`, `sse.type_length`, `sse.id_length` | Byte lengths after parsing, including LF between data lines |
| `sse.retry_ms`, `sse.chunked` | Most recent valid retry hint if present, and whether HTTP used chunked transfer |
| `sse.event`, `sse.id` | Case-sensitive text for predicates or explicit TSV columns. The default type is `message` |
| `sse.data` | Case-sensitive dispatched data. Available for matching and explicit TSV columns |

The `sse.data` predicate in the third inspection selects packet 12.
The [event parser](../../../protocols/sse/) decodes UTF-8, replacing
malformed sequences, then joins data lines with one LF. The exported
value is `left\x0aright` in one TSV cell. For a partial match across that
line break, use `sse.data contains "ft\x0ari"`. Use `sse.data` alone to match
nonempty text or `sse.data_length=0` to include empty events. Protect
command history and output when matching private data.

Blank lines commit IDs, including ID-only records. Later events inherit
the ID until a new ID or an empty reset. Each connection starts fresh.
The inspector makes no inference about which client reconnected.
Default JSON omits type, ID and data text. Raw TCP and frame columns
can disclose the entire message. Restrict these to trusted captures.

Each connection must start with a bodyless GET and a single HTTP/1.1
200 response with one `text/event-stream` field (optional UTF-8 charset)
or a terminal 204. Content coding and connection reuse are unsupported.
Fixed-length, chunked and close-delimited bodies all work. Only a FIN
ends the last form. At verified EOF, `discarded_tails` counts responses
with a partial line or undispatched data. A trailing record without its
blank line never dispatches.

There are 24 shared parser slots. Each holds up to 32 KiB of headers
at a time. The [SSE limits](../../../protocols/sse/README.md) apply
per line or event, so a long response can span many TCP packets.

## Query cleartext HTTP/2 across conversations

```sh
build/inspect/inspect tools/inspect/fixtures/http2.pcap --decode http2 38082 --tsv tcp.stream,http2.streamid,http2.headers.method,http2.headers.path --where 'http2.headers.method=="GET"'
build/inspect/inspect tools/inspect/fixtures/http2.pcap --decode http2 38082 --where 'http2.headers.status in {200..299} && flow.reverse=true'
```

Use the prior-knowledge server port. Each complete frame produces one
event on its completion packet. `http2.streamid` identifies the HTTP/2
stream within `tcp.stream`. `http2.length` includes the frame payload
and its padding. `http2.wire_length` also includes the nine-byte header.
`http2.data.length` excludes padding and the pad length
octet. Offsets start at the TCP byte stream origin, including the
24-byte client magic. Frame numbers start at one per direction.

A HEADERS or PUSH_PROMISE block can span CONTINUATION frames. The last
fragment carries the decoded fields. `http2.headers.start_packet`
preserves the opening frame's first packet. `http2.hpack.status` is
0 for pending, 1 for decoded, 2 for invalid compression, 3 for a limit,
4 for unavailable compression history and 5 for a decoded but unsupported
or invalid HTTP section. Invalid compression disables subsequent header
decoding on that side. Later complete frames remain observable.
`http2.headers.trailer` marks a regular-only section. The streaming view
does not validate complete request and response lifetimes.

Only the requested TSV columns expose `http2.headers.authority` and
`http2.headers.path`. Their [escaping and privacy rules](#filter-or-export-host-sni-and-paths)
match Host and request paths. JSON output never includes these values.

As with HTTP/1.1, gaps and unverified or conflicting overlaps stop that direction. Up
to 48 active senders share the dissection pool. Each frame payload and
joined compressed header block must fit 16 KiB. An exhausted budget
causes exit 4. The JSON summary counts all frames and header blocks
before filtering. For complete TCP reassembly and validated response
bodies use [HTTP/2 object export](objects.md#http2-response-objects).

### Follow concurrent HTTP/2 responses

```sh
gzip -dc tests/differential/http2-timing.pcap.gz >build/timing.pcap
build/inspect/inspect build/timing.pcap --decode http2 38082 --tsv http2.streamid,http2.request_in,http2.request_number,http2.time --where http2.time
build/inspect/inspect build/timing.pcap --decode http2 38082 --tsv http2.streamid,http2.request_in,http2.response_headers_in,http2.response_bytes,http2.elapsed --where 'http2.complete=true || http2.reset=true'
```

In the sample, packet 24 carries responses for streams 3 and 5. Both
end with trailing HEADERS. The client cancels stream 1 in packet 26.
`http2.request_in` identifies the packet that completed the request's
opening HEADERS frame. For stream 5 this is packet 18, even though
CONTINUATION in packet 20 completes the block. Use `http2.request_number`
to distinguish frames within a packet. A matching final status supplies
`http2.response_headers_in` and `http2.response_number`. Those links
continue through DATA, trailers and resets. `http2.response_bytes`
accumulates unpadded DATA.

* `http2.time` appears once on the final status. It measures from the
  request's opening HEADERS packet to the response's opening HEADERS packet.
* `http2.elapsed` measures from that request to each linked event's
  completion packet. Filter on `http2.complete=true` to time END_STREAM,
  or `http2.reset=true` to time cancellation.
* `http2.transfer_time` measures from the opening HEADERS packet of the
  final response to the packet completing END_STREAM. It includes trailer
  time. A response completed in its opening packet takes zero. Resets
  have no transfer time.
* All three durations use seconds. The corresponding `_ticks` columns preserve
  the original capture units. Missing clocks omit the affected duration.
  A reversed clock sets `http2.time_reversed`.
* `http2.unmatched` indicates a missing request. Invalid sequences set
  `http2.sequence_invalid`. Gaps and capacity omissions can instead
  yield `http2.history_lost`.

To select responses by the method that started the transfer, use
`http2.response.request_method`. Use `http2.response.status` for the
final status across DATA, trailers and later resets. This field is
absent on informational responses or a reset before final headers.
`http2.headers.method` and `http2.headers.status` describe only the
current decoded header block. Count complete frames to count transfers
once, or include resets separately to count cancellations.

```sh
build/inspect/inspect build/timing.pcap --decode http2 38082 --tsv http2.streamid,http2.response.request_method,http2.response.status --where 'http2.complete=true && http2.response.status in {200..299}'
build/inspect/inspect build/timing.pcap --decode http2 38082 --where 'http2.response.request_method=GET && http2.reset=true && !http2.response.status'
build/inspect/inspect build/timing.pcap --decode http2 38082 --interval 1 --sum http2.data.length --where 'http2.response.request_method=GET && http2.response.status=200'
```

To filter linked responses by request authority or path, use the
following fields. The first command selects DATA and the second reveals
sensitive values for the final response frames.

```sh
build/inspect/inspect build/timing.pcap --decode http2 38082 --where 'http2.type=0 && http2.response.request_authority=LOCAL && http2.response.request_path=/a'
build/inspect/inspect build/timing.pcap --decode http2 38082 --tsv http2.streamid,http2.request_in,http2.response.request_authority,http2.response.request_path --where 'http2.complete=true'
```

The values come from the request's completed HPACK block and apply
only on frames with `http2.request_in`. This includes linked resets
from either endpoint. Authority comparison folds ASCII letters. Path
preserves percent escapes and excludes queries and fragments.
[TSV escaping and privacy](#filter-or-export-host-sni-and-paths)
apply here too. The request's own fields keep their original names.

These response fields opt into the [same request storage](#match-responses-by-request-host-and-path)
in both capture order and file-backed replay. Matching frames borrow
the slot through END_STREAM or RST_STREAM. Each connection has its
own stream ID space. If full, the inspector keeps earlier requests,
increments `request_text_limits`, skips affected linked frames and exits 4.
`http2_summary.omitted_responses` counts skipped **frames**, since the
same stream may have many linked DATA frames.

To compare concurrent transfers, select final frames and inspect the
origin of each response. The sample yields 15.566 ms on stream 3 and
63.478 ms on stream 1.

```sh
gzip -dc tests/differential/http2-peer.pcap.gz >build/http2.pcap
build/inspect/inspect build/http2.pcap --decode http2 38082 \
    --tsv http2.streamid,http2.response_headers_in,http2.wire_length,http2.transfer_time_ticks,http2.transfer_time \
    --where 'http2.transfer_time in {0.001..0.5} && http2.wire_length>http2.length'
```

The [observer](../../../analysis/streams/h2_exchanges.omg) tracks up to
64 pending client streams per connection. Extra requests cause exit 4
without displacing earlier requests. The summary reports accepted
requests, matched final responses, completed and pending streams, matched
resets, correlation errors and capacity omissions before filtering.
Completion records END_STREAM on a linked response. Use the
[object catalog](objects.md#http2-response-objects) to validate and export
a body. Push promises and even-numbered streams have no request links.

## Query TLS across conversations

```sh
build/inspect/inspect tools/inspect/fixtures/hello.pcap --decode tls 38443 --where 'tls.handshake.type=1 && tls.handshake.alpn_h2=true'
build/inspect/inspect tools/inspect/fixtures/hello.pcap --decode tls 38443 --tsv tcp.stream,tls.handshake.type,tls.handshake.length,tls.handshake.ciphersuite --where 'tls.handshake.type in {1,2}'
```

`--decode tls PORT` examines TCP conversations with either endpoint on
the specified port, in one pass. Select a port from 1 to 65535. Profiles
are explicit. The normal packet reports and `--fields` stay independent.
Discover derived columns in `--filters` under `"scope":"tls"`.

Each complete outer record supplies one event. A packet can complete many
records. The packet number, timestamp, TCP fields and byte searches refer
to the completing packet. `tls.record.start_packet` identifies the first
header byte. Record numbers start at one per direction, offsets start at
zero and versions are the legacy header values. `tls.record.length` counts
payload bytes. `tls.record.wire_length` includes the five-byte header.
`tls.record.split=true` means the first header byte and the end of the
record were observed in different packets. Filters run after dissection and preserve the original
`tcp.stream`, `flow.first` and `flow.reverse` assignments.

When the first records carry an observable ClientHello or ServerHello,
the completing event exposes the first hello's type, length excluding
its four-byte header, legacy version, counts and flags. Only ServerHello
reports a selected ciphersuite. The offered version flags reflect explicit
supported_versions entries. Use `tls.handshake.start_packet` and
`tls.handshake.records` for a hello spanning multiple records. Status 1
means parsed, 2 needs another record, 3 invalid, 4 limited, 5 another
message. SNI requires an explicit TSV column. Certificate bytes, keys
and encrypted payloads stay out of this view.

```sh
build/inspect/inspect tools/inspect/fixtures/hello.pcap --decode tls 38443 --tsv tcp.stream,tls.handshake.certificates_length,tls.handshake.certificate_count,tls.handshake.certificate_leaf_length --where 'tls.handshake.certificate_count>=1'
```

This example selects packet 19 in TCP stream 1. The TLS 1.2 server sent
one 416-byte leaf in a 419-byte list. After a visible, uncompressed
TLS 1.2 ServerHello selecting X.509, the inspector checks the next
handshake for a Certificate. It uses only the server direction.
`tls.handshake.certificate_status` is 1 for complete list framing,
3 for inconsistent lengths or interruption and 4 for a limit.
`tls.handshake.certificate_start_packet` identifies the packet carrying
the handshake type and `tls.handshake.certificate_records` counts
contributing records. These fields attach to the final record and can
coexist with a hello. `tls.handshake.type` retains its hello meaning.
The same fields work for a proxy tunnel and `--large --decode tls`.

List lengths include the three-byte prefixes on opaque entries. The leaf
length excludes its prefix. These observations require no certificate
retention or DER interpretation. For the [DER envelope and selected
export](applications.md#export-visible-server-certificates), follow a
complete conversation. The TLS and proxy summaries count framed lists,
errors and limits separately in `certificate_lists`, `certificate_errors`
and `certificate_limits`.

JSON Lines ends with an unfiltered `tls_summary` including the selected
event count and per-direction outcomes. TSV emits selected rows only.
Check the JSON summary for evidence gaps. The streaming decoder needs a
SYN in each direction and contiguous payload sequence numbers. It stops
that direction at gaps, conflicting or unverified overlaps, short captures,
invalid or unsupported record headers. Reset ends both active directions.
Open means no FIN at a record boundary. Partial means an unfinished
record, hello or started certificate list. Earlier events remain visible. For reordering within
the [bounded follow limits](applications.md#longer-tls-and-http2-streams), try
`--follow FIRST --full --tls`.

The [global index](#inspect-services-in-busy-captures) uses the same
interface and VLAN scoping as flow filters. Up to 64 first hellos may be
pending at once, each bounded by 4096 bytes and 32 records. The server
Certificate limit is 128 KiB, 64 contributing records and 16 entries.
Table, hello or certificate limits cause exit 4 after available evidence. Outer records
use the unknown TLS profile and stream past payloads without retaining
them. The [capture benchmark](../../../tests/benchmarks/capture/) exercises one
direction beyond 4 GiB.

### Time the first TLS response

```sh
build/inspect/inspect tools/inspect/fixtures/hello.pcap --decode tls 38443 --tsv tcp.stream,tls.response_to,tls.time,tls.time_ticks --where tls.response_to
build/inspect/inspect tools/inspect/fixtures/hello.pcap --decode tls 38443 --latency --by tls.handshake.ciphersuite
gzip -dc tests/differential/tls-retry.pcap.gz >build/retry.pcap
build/inspect/inspect build/retry.pcap --decode tls 18445 --where 'tls.handshake.retry=true && tls.response_to'
```

The first capture has two replies. Packet 6 follows the ClientHello in
packet 4 by 5.419 ms. Packet 19 follows packet 17 by 2.337 ms. The
second capture includes a HelloRetryRequest and a later ServerHello.
Only the retry counts as the first response.

Use `--decode tls PORT` for direct TLS or `--decode proxy PORT` within
a CONNECT tunnel. Each [clock](../../../analysis/streams/hello_timing.omg)
runs from the packet completing the first ClientHello to the packet
completing the first ServerHello, HelloRetryRequest or immediate fatal
server alert. The alert must be the first server record. Client alerts
and later alerts do not affect the measurement. These times include
network transit and capture effects. They cannot measure authentication,
the end of the handshake or the latency of encrypted requests.

| Field | Meaning on the server response |
| --- | --- |
| `tls.response_to` | Packet that completed the matched ClientHello |
| `tls.time`, `tls.time_ticks` | Elapsed seconds and original interface ticks, when available |
| `tls.time_reversed` | The linked response has an earlier timestamp. Duration fields are absent |
| `tls.unmatched` | No unique earlier ClientHello, including a response starting before request completion |

[Latency summaries](statistics.md#response-latency) count unmatched and
untimed responses as missing. For replies that begin with an ordinary
ServerHello, add `--where 'tls.handshake.retry=false'` to exclude retries
and refusals. To study immediate refusals group by `tls.alert_message.desc`.

### Diagnose visible TLS alerts

```sh
gzip -dc tests/differential/tls-controls.pcap.gz >build/alerts.pcap
build/inspect/inspect build/alerts.pcap --decode tls 18444 --tsv tcp.stream,flow.reverse,tls.alert_message.level,tls.alert_message.desc --where 'tls.alert_message.fatal=true'
build/inspect/inspect tools/inspect/fixtures/hello.pcap --decode tls 38443 --where 'tls.record.content_type=21 && tls.control.status=2'
```

The first command after unpacking returns three visible fatal alerts.
The server rejected a protocol version (70) and an ALPN offer (120).
The client rejected an untrusted issuer (48). A visible warning has
level 1 and a fatal alert has level 2. The description is numeric,
including zero for `tls.alert_message.close_notify=true`.
`visible_alerts` and `fatal_alerts` count all visible alerts in the
TLS or proxy summary before filters.

The second query finds two records after the TLS 1.2 cipher change.
Their contents remain opaque. `tls.control.status` is 1 for a visible
single alert or `tls.change_cipher_spec`, 2 for an opaque control,
3 for another layout and 4 for malformed control bytes. Only visible
alerts expose `tls.alert_message` and its fields. The
[tracker](../../../protocols/tls/control.omg) stops after a cipher
change or application data in that direction. It also suppresses
alerts after a TLS 1.3 ServerHello, while recognizing the compatibility
CCS marker. Encrypted TLS 1.3 alerts inside application data are
indistinguishable here.

## Query CONNECT and TLS

Use `--decode proxy PORT` on the **client to proxy** TCP connection.
Supply the listening port of the cleartext HTTP/1.1 proxy. The
[tinyproxy fixture](../../../tests/differential/proxy-peer.pcap.gz)
contains a denied CONNECT followed by eight tunnels.

```sh
gzip -dc tests/differential/proxy-peer.pcap.gz > build/proxy-peer.pcap
build/inspect/inspect build/proxy-peer.pcap --decode proxy 30660 --where 'proxy.response && proxy.tunnel=false'
build/inspect/inspect build/proxy-peer.pcap --decode proxy 30660 --values proxy.target_port --where 'tls.handshake.type=1'
build/inspect/inspect build/proxy-peer.pcap --follow 55 --large --decode proxy --tsv tcp.stream,proxy.request_in,proxy.response_in,proxy.response.code,tls.handshake.type --where tls.handshake.type
```

The refusal in packet 6 has status 403 and no TLS records. Seven
ClientHellos target port 30661 and one targets 30662. In the selected
flow, packets 64 and 65 carry visible hellos after the CONNECT in packet
58 and the 200 reply in packet 62. A 2xx reply establishes the tunnel.
It says nothing about certificate checks or the success of a request
inside the tunnel.

| Field | Meaning |
| --- | --- |
| `proxy.response` | Present only on the row completing the final proxy response headers |
| `proxy.request_in`, `proxy.response_in` | Packets that completed the CONNECT and final response headers |
| `proxy.response.code`, `proxy.target_port` | Final status code and port from the request target |
| `proxy.tunnel` | True for a successful tunnel and its TLS records |

Each `tls_record` in the tunnel repeats the references, status code and
target port. TLS offsets start at the first byte inside the tunnel in
each direction. The existing TLS predicates and opt-in SNI text column
work here. The inspector omits CONNECT host and header text. Raw frame
and TCP payload exports may include proxy credentials.

The summary counts final headers even for denied requests. `records`
counts TLS records alone. `selected` counts all matching rows.
Connection outcomes such as `reset` are counted once per conversation.
The profile accepts one bodyless CONNECT with an explicit port and up
to eight interim responses. Sixteen 32 KiB slots hold ongoing headers.
After a non-2xx final response the observer ignores the remaining
payload. It does not retry a challenged request, decrypt TLS or
interpret arbitrary tunneled protocols. Sequence replay requires
a complete capture, so use a capture-wide query for reset flows.

## Query DNS over TCP across conversations

To retain the matching questions, replies and contributing TCP segments,
see [Save matched DNS messages](dns.md).

```sh
build/inspect/inspect tests/differential/tcp-dns.pcap --decode dns 53 --where 'dns.qname=example.test && dns.response_to=4'
build/inspect/inspect tests/differential/tcp-dns.pcap --decode dns 53 --tsv tcp.stream,dns.id,dns.qtype,dns.tcp.offset,dns.tcp.start_packet,dns.response_to
```

Select a known plaintext DNS port. Each complete length-prefixed message
produces a separate event, even when several finish in the same packet.
The example's queries both finish in packet 4. Their replies finish in
packets 5 and 6 in reverse order. The first command selects only packet 6.
Correlation runs before filtering. JSON includes numeric metadata and a
`dns_tcp_summary`. It omits names and answer contents. Select answer
fields explicitly in TSV.

TCP and frame fields, including `frame.contains`, use the completion
packet. `dns contains` searches the whole reconstructed message, so it
can find bytes split between segments. DNS field offsets in TSV start
at the DNS ID, excluding the
two-byte prefix. For the stream position add `dns.tcp.offset` and 2.
`dns.tcp.length` excludes the prefix. The start packet and zero-based
stream offset identify its first byte. The message number starts at
one independently per direction.

```sh
build/inspect/inspect tests/differential/tcp-dns.pcap --decode dns 53 --tsv dns.response_to,dns.time --where 'dns.time > 1'
```

This selects packet 6. Its message completed two seconds after query
packet 4. Both queries ended in that packet and their responses arrived
in reverse order. `dns.time` uses the same exact seconds and
`dns.time_ticks` the same tick units as [HTTP timing](#find-slow-responses).
Only a uniquely matched response with usable timestamps has a duration.

`dns.response_to` identifies a unique matching query's completion
packet. `dns.tcp.correlation` codes are 1 query, 2 matched, 3 ambiguous,
4 unmatched, 5 incomplete, 6 unsupported, 7 invalid and 8 unavailable
history. `dns.tcp.matches` counts retained candidates. Use
`dns.tcp.status=ok` separately to test DNS dissection. This field uses
the same codes as packet status, numeric in JSON and symbolic in TSV.

The [streaming DNS profile](../../../analysis/streams/README.md#streaming-dns-over-tcp)
requires an observed SYN and ordered TCP data per sender. Check the
summary for gaps, invalid lengths and capture cuts. Resource limits,
including lost history, return exit 4. For reordered segments in a
single conversation use the following mode.

## Query MQTT 3.1.1 across conversations

```sh
build/inspect/inspect tests/differential/mqtt.pcap --decode mqtt 19883 --where 'mqtt.topic="local/data" && mqtt.qos=2 && mqtt.client=true'
build/inspect/inspect tests/differential/mqtt.pcap --decode mqtt 19883 --tsv tcp.stream,mqtt.msgtype,mqtt.msgid,mqtt.qos,mqtt.topic_len,mqtt.msg_length
```

Choose a known plaintext broker port. Observe one event per MQTT control
packet, independently of TCP segment boundaries. The first example
selects one client publication in packet 16. The second lists 23 control
packets covering all 14 types. `mqtt.len` is Remaining Length, while
`mqtt.length` includes the fixed header. `mqtt.msg_length` counts only
application bytes in a PUBLISH. `mqtt.number` starts at one and
`mqtt.offset` at zero per direction. Frame fields refer to the completion
packet. The JSON summary includes unfiltered publication and payload counts.

Topic names may disclose private information. `mqtt.topic` matches exact,
case-sensitive bytes and is exported only when explicitly selected for
escaped TSV. For SUBSCRIBE and UNSUBSCRIBE it refers to the first filter
literally. Use `mqtt.item_count` to detect longer lists. QoS and return
code fields likewise describe the first list entry. Credentials, client
IDs and application bytes are excluded. Client ID lengths are available.

The [streaming profile](../../../analysis/streams/README.md#streaming-mqtt-311)
requires ordered data after a SYN and a supported client CONNECT before
broker data. Inspect the JSON summary for `unsupported`, `unpaired`,
`gap`, `partial` and `limit`. Resource limits return exit 4. For a single
conversation with out-of-order segments, [replay a complete flow](#replay-a-complete-flow).

## Query MQTT 5

Select `mqtt5` for a plaintext MQTT 5 broker. A level 5 CONNECT enables
the broker direction. Use `mqtt` separately for 3.1.1 conversations on
the same port. Both profiles share the [control fields](#query-mqtt-311-across-conversations)
and [reply measurements](#match-mqtt-replies). Level 5 adds AUTH
(type 15), broker DISCONNECT and numeric properties. Processing stops
on a malformed control. The inspector cannot verify authentication or
guarantee compliance with every negotiated setting.

```sh
gzip -dc tests/differential/mqtt5-peer.pcap.gz >build/mqtt5.pcap
build/inspect/inspect build/mqtt5.pcap --decode mqtt5 19883 --where 'mqtt.property.message_expiry_interval=120'
build/inspect/inspect build/mqtt5.pcap --decode mqtt5 19883 --tsv tcp.stream,mqtt.topic_len,mqtt.topic_alias_in,mqtt.topic --where 'mqtt.property.topic_alias=1'
build/inspect/inspect build/mqtt5.pcap --follow 1 --large --decode mqtt5 --where 'mqtt.property.subscription_identifier=7'
```

The second query reveals topic names. Packet 44 contains two PUBLISH
controls. The first binds alias 1 to `local/five`. The second has zero
topic bytes and uses that mapping. An explicit `mqtt.topic` filter or
TSV column sees the resolved name. The JSON `mqtt5_control` rows omit
topic text, identifiers such as the client name, property strings,
authentication data and message contents.

| Evidence | Meaning |
| --- | --- |
| `mqtt.property_len`, `mqtt.property_count` | Byte length excluding the length prefix and number of properties. Present for an explicitly empty list, absent when the control omits it |
| `mqtt.will_property_count` | Count from the separate Will property list |
| `mqtt.reason_code` | Reason including implicit success, or the first SUBACK or UNSUBACK code |
| `mqtt.property.topic_alias`, `mqtt.property.topic_alias_maximum` | Sender's alias and receiver's advertised maximum respectively, each on its own control |
| `mqtt.property.receive_maximum`, `mqtt.property.maximum_packet_size` | Explicit advertised limits |
| `mqtt.property.session_expiry_interval`, `mqtt.property.message_expiry_interval` | Seconds, when supplied |
| `mqtt.property.subscription_identifier`, `mqtt.property.payload_format_indicator` | First subscription identifier and explicit payload format |
| `mqtt.topic_alias_in` | Packet completing the latest assignment for this alias on this TCP sender |
| `mqtt.unknown_topic_alias` | Missing assignment or alias above the peer's advertised maximum |
| `mqtt.topic_alias_limited` | Mapping storage exhausted or the requested name was too long to retain |

The inspector keeps 256 mappings per scan, keyed by connection,
direction and alias. It retains up to 512 bytes per name only for
explicit text selection. A literal topic remains available directly
on its PUBLISH even when too long to retain. Unknown alias-only names
fail text matching. A storage limit increments `topic_alias_limits` in
the `mqtt5_summary` and returns exit 4. [Reader limits](../../../protocols/mqtt/v5/)
include 32 properties per list. All alias assignments and exchanges
are processed before filtering.

## Match MQTT replies

```sh
build/inspect/inspect tests/differential/mqtt.pcap --decode mqtt 19883 --tsv mqtt.msgtype,mqtt.request_in,mqtt.response_to,mqtt.time,mqtt.step_time --where 'mqtt.msgid=2 && mqtt.response_to'
build/inspect/inspect tests/differential/mqtt.pcap --follow 1 --large --decode mqtt --where 'mqtt.complete=true && mqtt.time>=0.04'
```

Packets 16 and 19 start independent QoS 2 publications with ID 2.
The final PUBCOMP in packet 25 acknowledges packet 23 and completes
the publication from packet 19. The first command shows the stages.
The second selects that final reply, 42.241 ms after packet 19.
Use [exchange capture](captures.md#save-an-mqtt-exchange) to save all
four stages when one matches.

| Reply fields | Meaning |
| --- | --- |
| `mqtt.request_in`, `mqtt.request_number` | Completing packet and sender-local control number of the original request |
| `mqtt.response_to`, `mqtt.response_to_number` | Same coordinates for the immediately preceding control on the opposite side |
| `mqtt.complete` | True on a matching terminal reply. False on successful PUBREC and on PUBREL. A negative MQTT 5 PUBREC completes the exchange |
| `mqtt.time`, `mqtt.time_ticks` | Elapsed seconds and original ticks since the initial request |
| `mqtt.step_time`, `mqtt.step_time_ticks` | Elapsed seconds and ticks since the preceding control |
| `mqtt.time_reversed` | A timestamp goes backward. The affected duration is omitted |
| `mqtt.ambiguous`, `mqtt.unmatched`, `mqtt.history_lost` | A disputed key, a reply without a matching key or an unusable connection history |

The [reply queue](../../../analysis/streams/mqtt_exchanges.omg) tracks
CONNECT, SUBSCRIBE, UNSUBSCRIBE, PINGREQ and both directions of QoS 1
and 2 PUBLISH. Linkage shows observed control flow. Check CONNACK and
SUBACK codes separately for success. Payload delivery remains unknown.
No time comparison is made when either timestamp is missing.

Each connection allows 16 outstanding or disputed keys. A DUP
publication, an incorrect stage or an overlapping key stays ambiguous
until close. Loss of either direction disables further matches.
The summary counts `matched_stages`, `completed_exchanges` and
`history_limits` before filtering. Exhausting a queue sets
`mqtt.history_lost` and returns exit 4. Other connections retain
their own history.

## Query WebSocket frames across conversations

```sh
build/inspect/inspect tests/differential/closed-ws.pcap --decode websocket 80 --where 'websocket.message.opcode=1 && websocket.mask=true'
build/inspect/inspect tests/differential/closed-ws.pcap --decode websocket 80 --tsv tcp.stream,websocket.opcode,websocket.payload_length,websocket.request_in,websocket.response_in
```

Choose a plaintext HTTP/1.1 server port. This mode requires ordered TCP
from a SYN, an observed WebSocket Upgrade request and its matching 101
response. It recognizes opening headers without verifying the accept
digest. Selected extensions, including compression, prevent handoff to
the frame parser. No decryption or standalone frame guessing is attempted.
The example's opening messages complete in packets 5 and 6. A masked
text frame finishes in packet 7. Packet 8 contains a pong and another text
frame. Each frame gets its own row.

The raw opcode is zero for continuation frames. For data frames,
`websocket.message.opcode` gives the initial text or binary opcode.
`websocket.message.offset` counts preceding data bytes in this message.
`websocket.message.length` is present on the final data frame. Controls
have no message fields. Header and payload together comprise
`websocket.length`. The sender-relative `websocket.offset` includes
preceding HTTP bytes. Frame numbers start at one per sender.

The summary counts recognized upgrades, frames, completed data messages,
control frames and data payload bytes before filtering. Check for partial
frames and fragments, malformed data, gaps, handoffs to unsupported
protocols and resource limits. Output excludes payloads and mask keys.
See the [streaming profile](../../../analysis/streams/README.md#streaming-websocket-frames).
