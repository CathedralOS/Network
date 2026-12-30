# Application evidence over observed TCP streams

Start with the TCP evidence you have. The caller owns the storage,
selects a protocol, and decides how to present each observation. This
package has no file, socket or console authority.

| Available evidence | First decision | Next owner |
| --- | --- | --- |
| Two retained TCP prefixes | [Check the SYN and stop at disputed bytes](decode.omg) | [Prefix analysis](#retained-prefixes) |
| One contiguous TCP direction through FIN | [Advance a record cursor](records.omg) | [Paired HTTP or WebSocket exchanges](exchange.omg) or [DNS transaction order](transactions.omg) |
| TCP sequence gaps after a known SYN | [Compare pending bytes](reorder/ranges.omg) | [Hold segments until the gap closes](#hold-out-of-order-segments) |
| TCP payload with recent retransmissions | [Verify previously observed bytes](recent.omg) | [Handle repeats before parsing](#handle-repeats-before-parsing) |
| A new TCP application | [Define a decoder](../dissector/tcp.md) | [Track message offsets and original packet numbers](extension.omg) |
| Ordered TCP segments across many flows | [Check sequence continuity](ordered.omg) | [Protocol adapters](../../tools/inspect/views/events/README.md) drive the per-sender decoders below |
| Verified byte ranges in a large file | [Check both directions](../../tools/inspect/views/large/sources.omg) | [HTTP/1.1 windows](object_windows.omg), [HTTP/2 windows](h2_windows.omg) or [event replay](../../tools/inspect/views/large/replay.omg) |

[Web version detection](web_version.omg) consumes the initial ordered
client payload slices. A complete connection preface selects HTTP/2.
An earlier mismatch selects the HTTP/1.1 parser for validation. A
partial match needs more bytes. Neither outcome proves valid messages.
The [mixed observer](../../tools/inspect/views/events/web.omg) keeps both
initial sequence histories until it can choose.

[Request text](request_text.omg) lets an application retain just the
Host or path until the final response. Call `remember` on a completed
request and `recall` on each linked response. Use a nonzero connection
key and the request's completion packet and ordinal from the HTTP
observer. Reuse keys only after `discard`. Caller-provided slots stay
claimed through provisional responses. A full slice refuses new entries
without replacing a request. Releasing a slot resets lengths and identity
but does not erase underlying bytes. Protect this memory as capture data.

For many simultaneous connections, [request_links.omg](request_links.omg)
offers the same operations on a caller-owned `Table`. Give each
connection a stable owner number from 1 through 4,096. One entry per
owner holds a combined Host and path up to 256 bytes. Additional or
longer requests use 128 shared full-size slots. Use the same owner
number, request ordinal and origin packet on recall. A missed lookup
returns false and clears output lengths. Use `forget` to cancel a
single HTTP/2 stream or `discard` to clear a connection. A full shared
pool can still accept a short request for an owner with a free entry.

The public direction names `a` and `b` in retained results and paired
cursors match the inspector's `--raw-a` and `--raw-b`. A sends the
first observed packet. B sends in the opposite direction. When a
decoder requires a client role, it assumes A.

## Find a decoder and a regression

| Protocol | Ordered segment input | Examples and failure cases |
| --- | --- | --- |
| TLS | [Records, hellos and control evidence](timeline.omg), [response time](hello_timing.omg), [server certificate spans](certificates.omg) | [Split records and conflicts](tests/tls.omg) |
| HTTP/1.1 service | [Host span, CONNECT, interim and DNS media evidence](http_service.omg) | [Header boundaries and media checks](tests/http_service.omg) |
| HTTP CONNECT | [Separate a proxy response from subsequent tunnel bytes](tunnel.omg) | [Split headers, denials and unpaired data](tests/tunnel.omg) |
| HTTP/1.1 | [Request and response pairing](web.omg), [optional request text](request_text.omg) | [Pipelining and handoff](tests/http.omg), [object framing](tests/http_objects.omg), [large bodies](tests/http_history.omg) |
| HTTP/2 | [Frame and header assembly](h2_timeline.omg), [multiplexed replies](h2_exchanges.omg) | [Interleaved streams and invalid compression](tests/http2.omg) |
| DNS | [Length-prefixed messages and reply tracking](dns_timeline.omg) | [Reordering and ambiguous replies](tests/dns.omg) |
| MQTT | [Control packets and CONNECT checks](mqtt_timeline.omg), [publication ranges](mqtt_messages.omg), [reply tracking](mqtt_exchanges.omg), [MQTT 5 properties](mqtt5.omg) and [topic aliases](mqtt_aliases.omg) | [Version refusal and partial packets](tests/mqtt.omg) |
| WebSocket over HTTP/2 | [Tunnel observation](websocket2.omg) | [Negotiation and DATA](tests/websocket2.omg) |
| WebSocket | [HTTP upgrade and frame state](ws_timeline.omg), [message catalog](ws_messages.omg) | [Early data and fragmented messages](tests/websocket.omg) |
| Server-sent events | [GET, response headers and incremental dispatch](sse.omg) | [ID persistence, split chunks and EOF](tests/sse.omg) |

Run `make check-analysis/streams` from the repository root for all
[registered groups](build.omg). See the [test guide](tests/) for the
shared fixtures and command-level comparisons.

[Stream diagnoses](diagnosis.omg) compare sender state immediately before
and after a segment. Supply the [overlap result](recent.omg) so a known
disagreement remains distinguishable from missing history. Use
`frame` for HTTP/2 header, reset and exchange findings that do not stop
the TCP sender. The [inspector](../../tools/inspect/guides/web.md#locate-failed-messages)
emits the stable number from the active `Code` case. `Clear` is silent.
[TLS and DNS diagnoses](diagnosis/messages.omg) evaluate complete records
while retaining the outer stream framing. See
[diagnosis tests](tests/diagnosis.omg) and the
[application guide](../../tools/inspect/guides/diagnostics.md).

## Classify a first HTTP exchange

Pass exactly one complete header, including its final CRLF pair, to
[http_service.read](http_service.omg). Pass zero for a request and its
recognized method number for each response. A nonzero `failure` uses
the [ordered stream status](ordered.omg). Ignore an interim outcome
when pairing the request. A 101 is final. For an origin-form request
the returned host span refers to the input buffer. Consume it before
reuse. The result never owns header text, a URL or body bytes.

[Service joins](../../tools/inspect/guides/http-joins.md) compare that
span with earlier questions and consume the other metadata. A positive
DNS media indication is header evidence only.

## Preserve HTTP header timing

For the [ordered HTTP/1.1 reader](web.omg), give each batch a one-based
packet number and a `Stamp` in the same capture clock as earlier batches.
The completed event includes `headers` for the packet that ended its
opening header. A linked response also carries `request_headers` from the
oldest pending request. These packet numbers can differ from `linked` and
the completion packet on a split upload or response. Missing clocks leave
`timed` false. The existing `delay` still measures message completions.
[Compare both HTTP versions](../../tools/inspect/guides/web.md#compare-completed-transfers)
using this evidence alongside the HTTP/2 opening HEADERS clocks.

## Retained prefixes

Import `{network_streams}/decode.omg` as `app`. Call
`|app|::analyze(@pair, |app|::HTTP)` or `|app|::analyze(@pair, |app|::TLS)`
on the retained [bidirectional TCP evidence](../conversations/). This pure
offline pass does not modify the pair. Parsing at the end of capture allows
a late conflicting retransmission to invalidate an earlier interpretation.
The [incremental HTTP observer](../http/) is also available for callers that
need to retire processed bytes.

- A is the assumed client for HTTP and WebSocket. Each direction requires
  an observed SYN. A gap or disputed byte ends the usable prefix. The
  observer rejects ambiguous sequence order, conflicting boundaries and
  observations outside capacity. Frame checksum decisions remain with the
  caller. No scanning for protocol signatures inside arbitrary bytes.
- HTTP/1.1 requests and responses pair in order. A 1xx informational reply
  preserves its request context, 101 switches protocols, HEAD suppresses
  the response body and successful CONNECT hands off the stream. Responses
  without a corresponding complete request stop as unpaired. Only a FIN
  with complete coverage can terminate a close-delimited response.
  Capture exhaustion or reset does not supply that boundary.
- [HTTP/1.1](opening.omg) and [HPACK](headers.omg) use the
  [shared method registry](../../protocols/http/method.omg) for both
  follow reports and event queries. Unknown verbs render as `other`.
- A GET and 101 with matching WebSocket Upgrade and Connection tokens,
  version 13, expected key/accept lengths and no accepted extensions
  enable passive frame decoding. This is a framing heuristic. It checks
  neither nonce encoding nor the challenge response. Use the WebSocket
  client for endpoint validation. The framing machine enforces masking,
  sequencing and UTF-8 rules. For a stream independently known to start
  at WebSocket frames, the library also accepts `WEBSOCKET` directly.
- TLS uses the [outer record decoder](../../protocols/tls/) in Unknown
  mode. The legacy version and content type describe the record envelope.
  [First-hello evidence](handshake.omg) joins aligned handshake records
  within the same usable prefix. Only a complete hello exposes its
  visible fields. No secrets, decryption or authentication are involved.

Each result direction contains up to 32 complete framing units from a
4096-byte TCP window. Offsets are relative to that direction's sequence
base. Intersect each range with TCP spans for per-packet attribution.
`available` is the contiguous undisputed prefix length. `consumed` covers
the completed units. `boundary` records transport conditions including
unaligned, gap, disputed, conflict, reset, FIN and limit. `status` also
reports parser stops such as incomplete, truncated at FIN, invalid,
unsupported, unpaired, handoff and limit. The parser never skips a failed
unit to search for a new boundary. A record larger than the retained
prefix can remain incomplete.

Run `make check-analysis/streams` at the repository root. The tests exercise
reordered segments, pipelining, interim responses, HEAD, chunked framing,
FIN, conflicting retransmissions, HTTP refusal, WebSocket upgrades and
masking, split TLS records and missing alignment.

For known cleartext HTTP/2 with prior knowledge, use HTTP2. Validate
the 24-byte client preface on A and read [frames](../../protocols/http2/)
independently in both directions. The preface counts towards consumed
bytes. Each Item reports type in code, exact stream ID, raw flags, content
range, padding, END_STREAM in final and END_HEADERS in complete. A missing
continuation at FIN is truncated. This profile does not follow h2c Upgrade
or interpret HTTP/2 inside TLS.

[HPACK analysis](headers.omg) joins complete header blocks in each
direction. Read the compressed summary on the frame carrying END_HEADERS.
A compression error marks later blocks unavailable in that direction,
while frame parsing continues. Counts and recognized pseudo-fields are
observations. They do not establish HTTP validity.

## DNS over TCP

Use profile `DNS` for a selected plaintext TCP conversation. The
[two-byte length decoder](../../protocols/dns/stream.omg) accepts complete
messages in sequence order. A length below 12 halts that direction.
An incomplete prefix or body reports `SHORT` until an observed FIN makes
it `TRUNCATED`. A malformed question inside an otherwise complete frame
has its own outcome. The next frame still begins at the advertised end.

The [DNS observation](dns.omg) retains the header and first question
metadata. `ready_packet` is the largest first-contributor ID across the SYN
and the prefix through the message's last byte. This includes a late
packet filling an earlier gap. Correlation merges both directions by
that number, assigning one-based serials in delivery order. Requests and
responses can share a completion packet with other messages. A unique
match names the request serial in `item.dns.request`. `item.request`
is reserved for other profiles.

The [question correlator](../dns/) retains 16 outstanding requests and
does not expire them by time in this profile. The capture supplies order
without timestamps. Ambiguity, history loss, unsupported and incomplete
questions are explicit. A match covers the echoed question only. It does
not validate answer records or authenticate a sender.

## Complete HTTP objects

Pass two closed, contiguous TCP byte slices to `objects.index` with A as
client and B as server. Read the catalog only on OK. The separate
[complete TCP observer](../tcp/#complete-directional-export) provides
the required coverage checks. Each direction may contain up to 1 MiB.
Use the same slices to interpret the resulting offsets. Part ranges
are relative to the server byte stream and exclude transfer framing.

Pair up to 64 complete requests and final responses in order. Allow up
to eight informational responses before each final status. Apply the
[HTTP framing rules](../../protocols/http/) with HEAD and CONNECT context.
An upgrade, successful CONNECT, extra bytes, unsupported syntax, missing
response or capacity failure rejects the catalog. The [CLI](../../tools/inspect/guides/objects.md#http-response-objects)
lists lengths and byte ranges or exports one body by number.

When the transfer came from a separate observation pass,
[object_selection.number](object_selection.omg) maps a `Transfer` to
a one-based object ordinal in the retained catalog. Supply a verified
connection and the length of its response bytes. The selector compares
method, status, body size and exchange identity, then checks every part
range. A zero result rejects missing, duplicate or inconsistent evidence.
For HTTP/2 the exchange identity is the stream ID. It can differ from
the ordinal. For an external HTTP/2 catalog use `external_number` with
the unpadded DATA spans for that stream only. It checks up to 65,536
ordered parts, their summed size and the end of the last part before
authorizing the first byte. See [direct export](../../tools/inspect/guides/objects.md#export-by-transfer-filter).

For [larger HTTP/1.1 transfers](../../tools/inspect/guides/objects.md#large-http-transfers),
use [object_windows.omg](object_windows.omg) after verifying both streams.
Call `start(request_bytes, response_bytes)` and provide a fresh zeroed
`objects.Catalog`. While the reader reports `objects.MORE`, call `request`
to learn which bytes to supply. Read exactly `length` bytes at the
given `offset` in the indicated direction. Call `feed` with that window.
The offset can skip verified payload bytes. The reader and catalog hold
no references into prior windows. Only `objects.OK` authorizes export.
Both readers use [the same pairing checks](objects.omg). The window
reader preserves field and body offsets across [HTTP framing windows](../../protocols/http/window.omg).

For filtered message reports, supply a fresh one-element array of
[`http_history.History`](http_history.omg) to `feed_events` on each call
in place of `feed`. Keep the same array across all windows. Read the
directional lists only after `objects.OK`. They cover complete requests
and all replies, including interim statuses. `event.offset` is relative
to that sender's stream. Host and request-target offsets are relative
to the message. A close-delimited reply needs the original server FIN
to identify its completion packet. The [inspector](../../tools/inspect/views/large/http_events.omg)
maps those coordinates back to the verified capture for field selection.

[Content coding](coding.omg) classifies the final response headers.
HTTP/1.1 uses wire spans and HTTP/2 uses the decoded HPACK fields.
Use `name` for the normalized label, including ordered pairs such as
`gzip, br`. For a compressed body, `outer` returns the transform to
remove first (or `ABSENT` for a single coding), then `inner` describes
the remaining transform. Unknown codings and longer lists stay unsupported.
Informational responses do not set the coding. A duplicate header or
a declaration in trailers marks the coding as conflicting. The catalog
still retains the original parts. The [optional CLI provider](../../tools/inspect/#decode-a-stored-representation)
owns expansion and its separate resource limits.

For MQTT pass `decode::MQTT`. The client direction starts at CONNECT
and the server at CONNACK. Each Item carries numeric MQTT metadata and
ranges relative to the start of that control packet. Only the outer
offset is relative to the stream. A missing or unsupported CONNECT
leaves broker data unpaired. The [wire parser](../../protocols/mqtt/)
also serves endpoint applications. This selector accepts 3.1.1 only.
Use [MQTT5](#mqtt-5-controls) for protocol level 5.

## Complete-direction record cursor

[records.omg](records.omg) provides a second entry point for complete,
aligned TLS, DNS, MQTT or prior-knowledge HTTP/2 streams up to 1 MiB per direction.
For capture data, validate the [strict TCP reconstruction](../tcp/README.md#complete-directional-export)
first. The cursor does no transport validation.

Use one fresh `Cursor` per sender. Call
`records.next(@mutable cursor, bytes, client, protocol)` repeatedly with
the same entire direction, sender role and protocol. A `READY` item uses
stream-relative offsets. Consume each item before advancing. On any other
status, stop. `FIN` means successful exhaustion. `TRUNCATED`, `INVALID`,
`UNSUPPORTED` and `LIMIT` report a parser stop without scanning forward.
The first terminal status persists. Check `cursor.count` for decoded
records and `cursor.consumed` for the total decoded prefix. This includes
the 24-byte HTTP/2 client preface.

The limit is 65,536 records per direction. Existing TLS hello and HPACK
subdecoder limits remain in force. The cursor holds one sender's protocol
state and no item list or borrowed slices. Use the [source index](../tcp/README.md#packet-origins-for-a-complete-stream)
to map offsets to packets.

## Streaming DNS over TCP

`dns_timeline.omg` uses `ordered.omg` per sender. Call `begin` once
per segment and `next` until no event is ready. The output is a single
DNS message of up to 65535 bytes, without the stream length prefix.
Even the two bytes of that prefix may arrive separately. Each incomplete
message needs one shared scratch slot until completion or termination.
A complete message within one segment bypasses the pool. Inspect supplies
24 slots. A length below 12 stops that sender. A malformed DNS body
retains a known boundary, allowing subsequent messages to be inspected.

Call `observe` in completion order with a unique zero-based conversation
index below 4096 and a one-based completion packet number. The tracker
matches ID, question, class and type in the opposite direction using the
[DNS observer](../dns/README.md). A match makes no claim about the answer.
Up to 64 conversations may simultaneously retain pending history, with
16 outstanding questions each. No time expiry applies. An empty queue
can be reused. Retire a closed conversation once both directions finish.
The tracker records evictions and pool exhaustion. Missing history
prevents unique attribution for that conversation.

Use `observe_stamped` with a [completion stamp](../dns/timeline.omg)
to recover elapsed ticks from a uniquely paired query. Pass the same
packet ID and timestamp to each message completed in that packet.
The tracker retains each pending question's time through partial queue
reuse. A backward or missing timestamp leaves `has_delta` false.

## Long DNS transactions

[transactions.omg](transactions.omg) merges two complete DNS-over-TCP
streams by the packet that first covered each ordered prefix. Call
`next` with a fresh cursor, then repeat on that cursor with the same
two byte slices and their complete [source indexes](../tcp/README.md#packet-origins-for-a-complete-stream).
A ready event gives the sender and one correlated `Item`. On exhaustion
check both `cursor.a.status` and `cursor.b.status`. The cursor keeps one
lookahead per direction and the same 16 pending questions used by the
ordinary DNS analysis. Eviction sets `history_lost`. Serial numbers
follow availability order, including multiple messages released by a
single gap repair. A response before its question remains unmatched.

## Complete HTTP and WebSocket exchanges

[exchange.omg](exchange.omg) walks a closed and unambiguous HTTP/1.1
byte stream pair with one pending request. Call `next` with the entire
client and server slices each time. A ready event is one request, one
reply or one WebSocket frame. Request numbers start at one. Informational
replies preserve the pending request. HEAD, CONNECT and close-delimited
bodies reuse the ordinary HTTP rules. A missing response or an extra
reply stops with `unpaired`. A successful CONNECT or an unsupported
upgrade ends HTTP parsing at `handoff`.

A recognized WebSocket handshake selects independent frame parsers for
the remaining bytes from A, then B. This is the same passive upgrade
heuristic as the ordinary observer. Neither channel authenticates the
peer. Check both per-direction statuses on exhaustion. An invalid frame
in one WebSocket direction does not authorize skipping ahead in that
direction or suppress valid evidence in the other.

## Complete WebSocket messages

Use [ws_messages.index](ws_messages.omg) to validate both closed
directions through the same HTTP upgrade and frame cursors. Only
`OK` authorizes reading the first `count` rows. A bad suffix or an
unfinished message in either direction clears the count. The caller supplies
a slice of message rows. A full slice returns `LIMIT` on the next data
message. The CLI budgets 4096 rows. The catalog records A before B.

A row's half-open `start..stop` range includes the headers and masks of
its data frames and any intervening control frames. `length` counts
data bytes only. Pass that sender's unchanged TCP bytes and a scratch
slice of at least `length` bytes to `copy`. It rechecks fragmentation,
frame roles and lengths while applying each mask separately. A false
result invalidates the scratch bytes. The [command guide](../../tools/inspect/guides/applications.md#export-websocket-messages)
explains packet attribution and output privacy.

## Streaming WebSocket frames

Keep a `ws_timeline.Connection` per ordered TCP conversation. Use
`web.begin` with its `http` state for every segment, including after the
upgrade. Drain `ws_timeline.next` with that batch until no event is
ready. Both protocols share the sequence cursor. The first frame can
start in the very segment completing the 101 response.

The observer requires [opening header evidence](opening.omg) on both
sides, a paired HTTP response, and no later pipelined or unfinished
client request. The opening key and accept lengths are checked without
validating the digest. A negotiated extension prevents frame dissection.
Inspect shares eight HTTP scratch slots during opening. Each upgraded
sender keeps a [WebSocket cursor](../../protocols/websocket/README.md#incremental-input)
with the RFC frame, 1 MiB message and 256 data fragment limits. The
cursor validates mask direction, UTF-8 and closing metadata without
retaining application bytes. An invalid frame stops that sender.

## Streaming MQTT 3.1.1

`mqtt_timeline.omg` accepts sender-specific segments through `begin` and
drains complete control packets through `next`. Supply a consistent
client role and indicate whether a supported CONNECT has been observed
when beginning a broker segment. The first broker packet must be CONNACK.
A refusal ends further decoding. This provides framing and direction
checks only. No delivery or acknowledgement state is inferred.

The [MQTT parser](../../protocols/mqtt/README.md) bounds each control
packet to 1 MiB. Each incomplete packet reserves a caller-owned scratch
slot. Complete packets in a single segment need no reservation. Inspect
uses two slots for simultaneous partial packets and reports `limit`
on exhaustion. An empty sample slice suppresses topic copying. To request
the full first topic or filter use a 65535-byte buffer and read exactly
the event's `topic` bytes. Treat scratch and sample storage as sensitive.

## MQTT 5 controls

Choose `decode::MQTT5` in bounded analysis or `records.next`. Use
`records.bind_broker` to attach the broker cursor to a client with a
verified level 5 CONNECT. For live segments choose `begin_profile`
with `level5=true` on both senders throughout the conversation. For
broker segments set `connected` from the client sender's `acknowledged`
flag. The broker can send AUTH challenges before CONNACK. AUTH alone
does not establish a grant. Unknown versions leave broker data unpaired.

The [level 5 reader](../../protocols/mqtt/v5/) validates the control
syntax, including property lists. Inspect `item.mqtt.v5` or
`event.info.v5` for [numeric evidence](mqtt5.omg). Test `encoded` and
`will_encoded` for the presence of each property length prefix. Use
`has` with the property identifier to distinguish a zero from an absent
numeric value. An implicit success code is zero. SUBACK, UNSUBACK and
a repeated Subscription Identifier expose the first value.

To link aliases, provide one [table](mqtt_aliases.omg) for the scan.
Call `observe` on every valid PUBLISH, including those that a later
filter will exclude. Use a unique stable sender ID for each direction
of each connection, the opposite sender's `alias_maximum` and the
topic length on the wire. Pass the same sample slice as `next`.
An alias-only reference returns the original completing packet in
`source`. Read only the returned `length` bytes. Never reuse a sample
after an unknown reference. Without a sample, the table still tracks
source packets. It holds 256 mappings and stores up to 512 bytes per
name. A remap clears the previous name even if the new value is too
large to save. See the [query examples](../../tools/inspect/guides/events.md#query-mqtt-5)
for how missing and limited mappings appear to consumers.

### MQTT replies and clocks

Create one [exchange queue](mqtt_exchanges.omg) per TCP conversation.
Call `observe` once for every ready control event in completion order,
before filtering. Supply the completing packet number, time availability
and exact interface ticks. Mark `queue.lost` after a TCP gap, reset,
overlap or framing error. Reusing a queue across connections can
associate unrelated packet IDs.

A matched finding retains both the initial request and previous control.
Each origin includes its packet and sender-local control number. A QoS 2
PUBCOMP links back to PUBREL and the opening PUBLISH. In MQTT 5 a
negative PUBREC ends the exchange immediately. Match numbered
packets by the initiating direction and packet ID. Independent
publishers can both use the same number. An unnumbered CONNECT or
PINGREQ uses the expected response type. QoS 0 has no reply.

For [exchange capture](../../tools/inspect/guides/captures.md#save-an-mqtt-exchange),
`Finding.exchange_slot` identifies the same opening control and every
matched reply through its terminal control. Values 1–16 are local to
the active exchange in this queue. The next request may immediately
reuse a freed slot. Keep a separate queue per connection and save packet
and control numbers for durable evidence. A zero slot identifies no
trusted link, including disputed keys and controls without a reply.

The queue keeps up to 16 outstanding or disputed keys. A completed
exchange releases its key immediately. Overlapping requests, a DUP
publication or an unexpected stage on a retained key prevents further
matching for that key. An unsolicited reply without a key is unmatched.
Capacity refusal marks the queue lost and reports `exhausted` once.
[The CLI](../../tools/inspect/guides/events.md#match-mqtt-replies)
reports measured intervals and the corresponding uncertainty.

## Complete MQTT 3.1.1 records

For MQTT use `records.next` with protocol MQTT and `client=true` for the
client stream. Before walking the broker side, pass the fresh broker
cursor and the observed client cursor to `records.bind_broker`. A valid
3.1.1 CONNECT must be the first accepted client control packet. A missing,
truncated, invalid or unsupported CONNECT leaves broker data `unpaired`.
The broker direction must begin with CONNACK. Use each cursor only for
its original role, protocol and complete input slice.

### Publication catalog

[mqtt_messages.index](mqtt_messages.omg) takes caller-owned publication
slots followed by complete client and broker byte slices. It requires a
successful CONNACK, rejects Session Present with Clean Session and
refuses trailing client bytes after DISCONNECT. The two record cursors
validate the remaining control packets, retaining one row per PUBLISH.
A short output slice, malformed suffix or other refusal gives count zero.
Only read the first `count` rows when the returned status is `OK`.

Each row's `start..stop` range covers a whole PUBLISH packet in its
sender's bytes. The topic occupies `topic_length` bytes from `topic`.
The data occupies `payload..stop`. Either sender can publish. The
[CLI](../../tools/inspect/guides/applications.md#export-mqtt-publications)
numbers client rows before broker rows. This catalog does not track
QoS acknowledgment state, subscription matching or application delivery.

Use `index_profile(rows, client, broker, decode::MQTT5)` for version 5.
AUTH challenges may precede CONNACK but cannot substitute for it.
The [alias table](mqtt_aliases.omg) maps at most 256 distinct
sender and alias pairs to row numbers across the two directions.
Literal names remain in the original byte slices. For an alias-only
reference, `assignment` is the one-based index of the publication that
supplies its topic. The new row's `topic` and `topic_length` identify
those earlier bytes. No topic is copied or truncated. An unknown or
out-of-range alias, a subscription identifier on a client publication
or an invalid suffix rejects the entire catalog.

## CONNECT and tunnel bytes

[tunnel.omg](tunnel.omg) observes a bodyless CONNECT and its final proxy
response on one ordered HTTP/1.1 connection. A caller supplies one
zeroed `Connection` per TCP flow and a shared slice of `Scratch` entries.
Each slot holds a 32 KiB [HTTP header](http_header.omg) until completion
or error. Treat its contents as sensitive, including released slots.

Call `advance` with the sender state after [TCP acceptance](ordered.omg),
including FIN and errors. The step with `response=true` identifies the
packet completing the final header. `offset` points just past the header
in that packet. The connection retains the target port, request and
response packet numbers, and status code. Only `connection.tunnel`
permits handoff. Forward the suffix at `offset` and all subsequent
accepted data to the selected consumer without a second TCP acceptance
step. The [inspector](../../tools/inspect/views/events/proxy.omg) uses
the existing TLS record decoder.

The target must include an explicit nonzero decimal port and a host
accepted by [the URL host parser](../../protocols/url/host.omg).
At most eight provisional responses can precede a final response.
An upgrade, ambiguous framing, early tunnel data or connection reuse
cannot start another tunnel. A denial stops at the response headers.

## Follow a TLS 1.2 server certificate chain

[certificates.index](certificates.omg) requires complete client and server
byte streams aligned at the initial hellos. It checks outer record lengths
in both directions with a 65,536-record limit per direction. It accepts the
first visible server Certificate immediately after ServerHello. A different
handshake or a change to another record type ends that attempt. It never
searches encrypted traffic. The 4,096-byte hello limit applies only to
the hello, even when the next message shares a record.

A caller-owned catalog stores at most 131,072 handshake bytes and 64
contributing record spans. Use [certificate.OK](../../protocols/tls/certificate.omg)
before reading any of its 16 entries. `position` maps a zero-based handshake
offset to its byte in the server TCP direction and returns zero outside
that handshake. This accounts for intervening TLS headers. A malformed
later envelope or incomplete record suffix leaves the catalog empty.
See [inspect examples](../../tools/inspect/guides/applications.md#export-visible-server-certificates).

## Hold out-of-order segments

Use [reorder/queue.omg](reorder/queue.omg) when a reader has one pass
through a trace. A zero-initialized `Queue`, `Counts`, and a fixed slice
of up to 128 caller-owned `Payload` slots serve up to 8,192 senders.
Use distinct sender numbers for every direction and connection. Slots
retain sensitive bytes even after release. The caller must keep the
same storage alive and unchanged through the scan.

1. Call `inspect` before [checking recent retransmissions](#handle-repeats-before-parsing).
   Pass the sender's current `Window.order`. Only `Deliver` should reach
   the ordinary repeated-byte checker and decoder. `Held` retains a
   complete future segment. `Duplicate` needs no output. `Conflict`
   and `Limit` retire the sender. Use `stop` to retire its peer too if
   later replies would depend on missing evidence.
2. After each delivery call `take` with the updated frontier until
   `source` is zero. Each nonzero result identifies an original packet.
   Feed `storage[slot].bytes[skip..length]` at `sequence` with the returned
   flags through the same recent-byte checker and decoder. Use these
   bytes before the next call to `inspect`. A zero-length result with
   a nonzero source can supply a FIN.
3. At EOF, call `finish`. Check `pending`, `first_pending`, `discarded`,
   `limits` and `conflicts` before declaring a complete history.
   `first_conflict` and `disputed_source` identify the first mismatched
   pair. An exact retransmission can account for covered queue entries
   without an additional delivery.

Segments up to 65,535 payload bytes can wait beyond a gap. The queue
requires a known in-order frontier and rejects the ambiguous half of
the sequence space at exactly 2³¹ bytes. Future overlaps are checked
before any disputed bytes are released, including disagreement about
the end of a FIN. The queue cannot retract bytes already handed to a
decoder. Continue checking delivered prefixes in `recent.omg`.
See the [native and Psi examples](tests/reorder.omg) for wraparound,
overlap, truncation and exhaustion.

## Handle repeats before parsing

Keep one zeroed [recent.Window](recent.omg) per TCP direction. Supply
every segment, including SYN, control-only packets and truncated data, to
`recent.observe` before the strict parser. Set the segment's declared
length from the TCP payload extent and pass only captured payload bytes.

| Decision | Action |
| --- | --- |
| `Original` | Pass the complete segment to the ordered parser |
| `Duplicate` | Skip the identical repeated payload |
| `Prefix` | Use `recent.suffix(segment, decision.repeated)` with `payload[decision.repeated..]`. A newly observed FIN can leave an empty suffix |
| `Conflict`, `Unknown` | Record the observation and let the strict parser stop on the original overlap |

The ring holds 4,096 bytes ending at the current expected sequence.
Addressing by low sequence bits works across a 32-bit wrap. The
standalone `observe` reports `Unknown` for an earlier starting position.

For larger retransmissions keep a single zeroed
[`recent_segments.Store`](recent_segments.omg) per scan. Pass a
one-element slice to `recent.observe_shared(window, stores, sender,
segment, payload)`. Use one stable numeric key per TCP direction and
never reuse that key with a new window. The store keeps the latest 32
newly accepted payloads across all senders, each up to 65,535 bytes.
A duplicate consumes no slot. A prefix with new data adds only the
new suffix. Each slot uses absolute offsets in that sender's payload
sequence to distinguish wraps.

For many short TCP conversations, use `recent.observe_prefix(prefix,
window, stores, sender, segment, payload)` for every segment in a
direction. Supply a zeroed `recent.Prefix` and a separate zeroed
`recent.Window` for each sender. Keep them paired for the whole scan
and use `prefix.order` as the current frontier. A short sender stores
its first 256 contiguous bytes in the prefix. The first noncontiguous
payload or a longer stream moves that prefix to the full ring before
checking the segment. The shared store receives each accepted span
once. Separate arrays let a hosted adapter defer touching full-window
pages for short senders.

A repeated prefix can span multiple slots. Every byte must match.
If an older part is missing and the visible part agrees, the result is
`Unknown`. A changed byte in the visible tail still yields `Conflict`
after an eviction. Inconsistent FINs and payload past a known FIN also
fail. No history can fill a sequence gap. See the [boundary tests](tests/recent.omg)
and [capture adapter](../../tools/inspect/views/events/retransmissions.omg).

## Begin at the first visible payload

Keep the strict `ordered.accept` path when the sender's SYN is required.
A caller inspecting a capture without that handshake can opt into
`ordered.start_visible(@mutable state, segment, length)` immediately before
`accept` on the same complete payload. It returns true only once for an
unstarted cursor, a nonzero packet ID and a nonempty ACK segment without
SYN or RST. The caller must validate application framing from the first
byte. This operation makes no claim about prior bytes, authentication or
transaction alignment.

The live `ordered.State` has a new `visible_start: u64` field. Explicit
initializers should set it to zero or use `..`. Zero-initialized callers
keep the strict behavior. On acceptance, propagate the nonzero origin
packet through result metadata, including after recent-byte history
promotion. A subsequent SYN cannot validate an inferred start. See
[retransmission tests](tests/recent.omg) and the
[report policy](../../tools/inspect/guides/events.md#start-without-a-captured-handshake).

## Streaming TLS dissection across flows

`ordered.omg` verifies TCP sequence continuity separately in each direction.
It anchors on SYN or SYN-ACK, handles data on SYN, ignores empty ACKs,
accepts repeated empty SYNs and tracks sequence wrap. A gap or any
overlapping data ends this direction, including a retransmission whose
bytes would require retaining old data to compare. RST ends the connection.
Use the full reassembler for bounded traces with reordering.

`timeline.omg` needs one Sender per direction. Use the same exclusive pool
of Scratch slots throughout a capture. Call `begin` once for each segment
and `next` with the same entire payload slice until `ready` is false.
Reset the opposite sender on RST. Check `status` after EOF. Open means the
last observed record ended at a boundary with no FIN. Partial identifies
an unfinished record, first hello or started server Certificate at EOF or FIN.

Each sender holds a five-byte record header and counters. A pending first
handshake can reserve one slot for up to 4096 plaintext bytes across
32 consecutive records. A completed, failed or abandoned hello releases
its slot. Exhaustion yields hello status 4 while outer framing continues.

The [control tracker](../../protocols/tls/control.omg) sees each completed
record. It can recognize visible two-byte alerts and one-byte cipher
changes across split TCP segments. Check `event.control.status` before
using numeric fields. The bounded decoder and complete record cursor
use the same tracker. An isolated `decode.record` result has only outer
framing because earlier cipher changes are unknown.

A visible TLS 1.2 ServerHello with X.509 and no compression arms a
[certificate list cursor](certificate_timeline.omg) for the immediately
following handshake. Its fixed per-sender counters retain no certificate
bytes. A list can start in the same record as the hello, span 64 records
and cross packet boundaries. The completing event carries counts and
lengths for a framed list. A malformed or oversized list reports only
status and provenance. This passive observation requires no client-side
handshake evidence. [Full follow](#follow-a-tls-12-server-certificate-chain)
checks both hellos, the DER envelopes and complete record streams.
No other bodies are retained. A later gap cannot retract earlier events.

### Time the first TLS response

Keep one [clock](hello_timing.omg) per TCP conversation. Pass every
ready timeline event to `observe` before filtering. Supply the sender
role, completing packet number, clock availability and original ticks.
The first visible ServerHello or an initial fatal server alert is
a response. A HelloRetryRequest occupies the ServerHello slot. The
clock cannot report further handshake rounds or completion of TLS.

`request` refers to the packet that completed the ClientHello.
`measured` distinguishes a zero duration from unavailable timing.
`reversed` retains the link but omits the duration. Missing or repeated
requests and a response that began before the request completed give
`unmatched`. Reuse neither the clock nor packet IDs across connections.
See the [TLS timing examples](../../tools/inspect/guides/events.md#time-the-first-tls-response).

## Streaming HTTP/1.1 dissection

`web.omg` uses the same ordered segment input as `timeline.omg`. Keep a
Connection per TCP conversation and a shared pool of Scratch slots.
Pass the direction relative to the selected server port to `begin`.
Call `next` until ready is false, including on an empty FIN. The client
side is index zero. Check `status` for each side and compare request
and final response counts at capture EOF.

For timing, set `batch.stamp` after `begin` and before calling `next`.
Use one interface clock throughout a connection. `event.delay.valid`
distinguishes a measured zero from an absent or backward timestamp.
Paired responses measure from the end of the request to the end of
the response. [Large-file replay](../../tools/inspect/views/large/http_events.omg)
uses the same `elapsed` rule on the original completion packets.

Requests queue by completion order with at most eight outstanding.
Informational replies leave the oldest request pending. A validated
request header can supply context for an early 100 Continue. The
completion packet then remains absent. HEAD responses are bodyless and
101 or successful CONNECT causes terminal handoff. An unpaired response
halts that side. A completed request remains observable if a later
response fails.

Each active message uses one Scratch slot, released at completion,
error or reset. The [ordered HTTP parser](../../protocols/http/#framing-ordered-segments)
retains a 32 KiB opening and 8,194 bytes for unfinished framing. This
supports fixed, chunked and close-delimited messages with an observed
extent up to 2,147,483,647 bytes. Chunk payloads can span many packets.
Only a contiguous FIN terminates a close-delimited body.

## Server-sent events

Use [sse.omg](sse.omg) for one cleartext EventSource exchange per TCP
connection. A caller owns a zeroed `Connection` per flow and a shared
slice of `Scratch` entries. Each entry holds a 32 KiB [header
buffer](http_header.omg), [media checks](sse/headers.omg), an HTTP transfer decoder and an [event
parser](../../protocols/sse/README.md). The inspector provides 24 entries.

1. Call `begin` for every ordered segment including a bare FIN. Pass the
   TCP payload length and whether the sender is the client.
2. Pass the resulting batch and the same payload to `next`. While
   `ready` is true, read the lengths and consumed entity offset. The type,
   ID and data in `pool[connection.scratch_id - 1].entity.parser.event`
   remain valid until the next call. Treat all three as sensitive.
3. Drain the batch until `ready` is false. Use `status` to distinguish
   incomplete headers, refusal, limits, sequence errors and FIN. A
   completed entity or terminal error releases its slot. Keep the pool
   alive for all connections in a capture.

The [body cursor](sse/body.omg) feeds each fixed-length, chunked or
close-delimited entity fragment independently. It emits at the blank
line even if more HTTP data is pending. EOF discards any unterminated
record. Only an observed FIN ends a close-delimited response. Follow
the [inspector example](../../tools/inspect/guides/events.md#query-server-sent-events)
for the supported headers and event fields.

## Explicit string sampling

`timeline.next_selected` and `web.next_selected` take an extra mutable
slice of [Sample](selected.omg) after the scratch pool. Supply one entry
to obtain the current event's client SNI or request Host, and request
path when available. The byte lengths reset on every call. Read only
the reported prefixes. The buffers may contain sensitive data and are
not scrubbed after use.

The HTTP path comes from origin-form or absolute HTTP(S) targets with
a slash. CONNECT and asterisk targets have no path. No query, fragment
or authority bytes are copied into the path. This extraction does not
validate or normalize URLs. Host is the trimmed request field, including
any explicit port.

## HTTP/2 object catalog

Use `h2_objects.index` on two complete, undisputed, closed TCP directions,
starting at the HTTP/2 client magic and the server SETTINGS frame.
The result uses the [HTTP object catalog](objects.omg). An HTTP/2 row
has a nonzero stream ID. Rows follow opening request order. Read results
only after OK. The index resets its count on any framing failure.

Each direction has its own frame and HPACK decoder. Header blocks are
decoded in wire order across all streams. CONTINUATION frames must be
contiguous. Opening client stream IDs must be odd and increasing.
Requests require one method, scheme, authority and path pseudo-field
before regular fields. The profile accepts HTTP and HTTPS schemes,
origin paths and OPTIONS asterisk. Host alongside authority, CONNECT,
push promises, resets and error GOAWAY are outside the export profile.

The server must provide exactly one final status per request. Up to eight
informational responses may precede it. Both stream directions require
END_STREAM. Request and response trailers close their respective sides.
Content lengths must match DATA totals with bodyless rules for HEAD and
304. Each response Part points into the server byte stream and excludes
frame headers and padding. Interleaved streams can occupy the same
response header-to-end interval, so always use the individual parts.

Limits are 1 MiB and 65536 frames per direction, 64 requests, 64
nonempty response DATA spans per request and the [HPACK limits](../../protocols/http2/).
This is a conservative export profile. It does not check flow control,
apply SETTINGS limits across directions, validate full URI grammar or
decode content encodings.

### HTTP/2 in external storage

Use [h2_windows.omg](h2_windows.omg) after verifying complete TCP coverage
in both directions. The [host adapter](../../tools/inspect/views/large/http2.omg)
shows the full loop. Initialize `start(requests, responses)` with lengths.
While the reader reports `objects.MORE`, use `reverse` and `offset` to
choose the next position. Call `required` with the next nine bytes.
A zero size means the input cannot supply a complete frame. Feed exactly
the requested bytes, including the 24-byte preface on the first call.

Each nonempty server DATA event supplies a stream ID and an unpadded
range in the server direction. Keep the ranges of interest in order.
Only final `objects.OK` permits use of the catalog and these ranges.
`external_parts` holds the count for each object. The inline `count`
and `parts` belong to the retained profile. A single direction permits
65,536 frames and 2,147,483,647 TCP bytes. The same header, HPACK and
declared length checks apply as in the retained profile. In particular,
an explicit Content-Length must fit the 16 MiB field profile.

## Observe WebSockets over HTTP/2

[websocket2.omg](websocket2.omg) joins [extended CONNECT](../../protocols/http2/README.md#websocket-extended-connect)
to HTTP/2 DATA. It keeps one [incremental receiver](ws_timeline.omg)
per tunnel direction. It never stores message bodies. Keep a separate
`Connection` and nonzero owner per TCP conversation. Lend a bounded
array of `Tunnel` values to all active connections.

1. Use [the HTTP/2 timeline](h2_timeline.omg) with ordinary TCP ordering.
   Before reading a frame save the sender's one-based scratch slot.
   Call `next_opening` with one `Opening` to inspect a decompressed
   block. The ordinary `next` API uses an empty slice and preserves
   its original event semantics.
2. On a ready event call `websocket2.accept` with the complete validated
   envelope from the saved scratch slot, including its nine-byte header.
   Use the same packet number, side and `Opening`. Carry both HPACK
   contexts across ordinary requests and unrelated responses. A
   CONTINUATION completing an opening refers back to the HEADERS
   packet and inherits its END_STREAM flag.
3. While `cursor.slot` is nonzero call `websocket2.read` with the
   **same envelope** and tunnel array. Drain before another packet or
   any use of the scratch pool, even on FIN. An HTTP/2 frame can finish
   several WebSocket frames and a valid WebSocket frame can span DATA
   boundaries. Ignore `Ignored` results. Frame offsets are relative to
   the unpadded DATA bytes of that stream and sending direction. Start
   references identify the first packet of the containing DATA frame.
4. Call `interrupt` when a connection loses TCP ordering or terminates
   with open tunnels. Count still-owned slots at capture EOF as unfinished.
   Keep all sender, scratch and connection state private to the scan.

The server must advertise support before a fresh odd client stream.
Offers, successful replies, refusals, resets, normal close and invalid
stream transitions produce separate evidence. An unsupported response
selection, early DATA, a bad mask or a partial close releases the affected
slot. Other streams keep their independent cursors. Running out of slots
declines the new tunnel. Compression failure or revocation of the setting
stops new tunnels and retires outstanding ones on that connection.
The passive profile assumes an intact cleartext preface and in-order
delivery. It does not authenticate the peer, account for flow-control
windows or make security decisions for an active connection. See
[the tests](tests/websocket2.omg).

## Streaming HTTP/2 frame events

`h2_timeline.omg` accepts SYN-anchored ordered segments on a chosen port.
Call `begin` for each packet and `next` until ready is false. Pass the
same Scratch pool throughout, and either an empty sample slice or
one Sample for explicit header extraction. Call `reset` for the opposite
side on RST. Check `status` on both senders at EOF.

The first client bytes must match the HTTP/2 connection preface.
Each side must start its frame sequence with SETTINGS. A sender holding
a slot retains its frame prefix, pending compressed header bytes and
directional HPACK table through successive frames. FIN, reset and fatal
framing errors release the slot. Each frame payload and joined header
block is bounded by 16384 bytes. Lost HPACK context prevents further
header decoding while the outer frame walk continues.

A decoded request section can supply a method, authority and path.
A response section can supply status. An isolated regular field block
is reported as a trailer candidate. Use the object catalog for checks
that require validation across an entire stream lifetime.

### Correlate concurrent HTTP/2 streams

Give [h2_exchanges.observe](h2_exchanges.omg) one Connection per flow and
one ready frame at a time in capture order. Pass its direction, packet
number and optional timestamp on the connection clock. A completed header
block uses the packet and number of its opening HEADERS frame. The
END_STREAM flag also comes from that frame. The block only becomes
observable after END_HEADERS. Data received on other streams can still
advance independently.

An `opened` finding includes `request` with that opening frame origin.
Call [remember](request_text.omg) with a nonzero connection key, the
origin packet and stream ID. Only save bytes after HPACK decoding
completes. On `matched`, recall with the same key and retain while
neither `complete` nor `reset` is set. On `invalid`, forget just that
stream. Discard all keys for the connection on interruption or closure.

A connection tracks up to 64 pending requests on odd stream IDs.
Informational responses keep a slot open. Final response headers retain
their origin for DATA and trailers. `Finding.request_method` holds the
[method code](../../protocols/http/method.omg) on opening and on each
match. `Finding.response_status` is zero until a final status and then
stays with the stream through DATA, trailers or reset. These two fields
add eight bytes per retained stream on x86-64. A response END_STREAM
releases its slot. A reset from either sender releases just that stream. A reused ID,
second final status or inconsistent trailer cannot establish a new link.
Pushed streams and connection control frames do not enter the table.
The byte total counts unpadded response DATA. It does not establish
content-length agreement or validate the body.

On exhaustion the table keeps existing slots and marks the omitted
request. Later missing origins can be ambiguous, so the observer flags
lost history. A fresh larger stream ID can use a released slot. Call
`interrupt` after a directional TCP failure. Subsequent replies on this
connection lose their links, while outstanding requests remain pending.
For field semantics see [HTTP/2 timing](../../tools/inspect/guides/events.md#follow-concurrent-http2-responses).
