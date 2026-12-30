# Read a service timeline

[Inspector](../README.md) · [Stream events](events.md) · [TCP diagnostics](tcp.md#diagnose-tcp-conversations) · [DNS fallback](statistics.md#dns-questions-and-response-times)

Trace several services in a single pass by default. List up to eight explicit
`NAME:PORT` bindings, separated by commas. The inspector writes JSON
Lines in capture order and a final `timeline_summary` row. It can read
a pipe. Time windows and whole-flow exports need a seekable capture.
It never contacts a service or opens a network interface.

- [Trace a guest](#follow-one-guest-workload) and [choose bindings](#choose-bindings)
- [Filter applications](#filter-application-events) and [export TSV](#export-a-table-of-matching-events)
- [Include nearby events](#include-nearby-events)
- [Save selected flows](#save-flows-behind-matching-events) or [include nearby flows](#save-the-flows-behind-a-time-window)
- [Trace EventSource](#trace-server-sent-events) or [follow tunnels](#distinguish-tunnels-and-messages)
- [Count each service](#count-packets-and-events-by-service) or [compare intervals](#count-services-on-a-shared-clock)
- [Check completeness](#interpret-ordering-and-limits)

## Follow one guest workload

The [IPv4 guest](../../../examples/resources/dns/) receives a truncated
DNS response, retries over TCP and uses two concurrent HTTP connections.
Run from the repository root after `make inspect`.

```sh
gzip -dc examples/resources/dns/resources-4.pcap.gz |
  build/inspect/inspect /dev/stdin --timeline dns:53,web:18184
```

Expect 24 events. UDP packets 10 and 11 share DNS ID 469. The TCP
retry starts at 14. Its answer at 19 refers to the question at 17.
The first GET completes in packet 32. Its response completes in
packet 101 after another connection handles three exchanges.

To inspect only events on the first web connection after packet 90,
keep the same bindings and add a packet predicate.

```sh
gzip -dc examples/resources/dns/resources-4.pcap.gz |
  build/inspect/inspect /dev/stdin --timeline dns:53,web:18184 \
    --where 'tcp.stream=1 && frame.number>90'
```

The reply still carries `web.request_in=32`. All selected services
update their state before filtering. Stream numbers count other observed
traffic too. Use `flow.first` for the first capture packet. A shared
clock or address alone cannot link independent connections. Use the
[service joins](joins.md) for DNS candidate evidence and timing.

## Choose bindings

| Name | Transport | Report |
| --- | --- | --- |
| `dns` | UDP and TCP | Datagram status and DNS fields, TCP messages and reply links |
| `web` | TCP | [HTTP/1.1 and HTTP/2](web.md) requests and response headers |
| `tls` | TCP | [TLS records and cleartext handshake evidence](events.md) |
| `quic` | UDP | [Long headers](quic.md), including coalesced headers |
| `mqtt` | TCP | [MQTT 3.1.1](events.md#query-mqtt-311-across-conversations) controls and reply links |
| `mqtt5` | TCP | [MQTT 5](events.md#query-mqtt-5) controls, property metadata and reply links |
| `sse` | TCP | [Server-sent events](events.md#query-server-sent-events) and stream outcomes |
| `proxy` | TCP | [CONNECT responses and cleartext TLS metadata](events.md#query-connect-and-tls) |
| `websocket` | TCP | [Frames after a successful HTTP/1.1 Upgrade](events.md#query-websocket-frames-across-conversations) |
| `websocket2` | TCP | [Extended CONNECT lifecycle and frames by HTTP/2 stream](websocket2.md) |
| `resp` | TCP | [RESP2](resp.md) command and reply structure |
| `git` | TCP | [Git v2](git.md) packet lines |

Use one profile per transport and port. For example,
`tls:443,quic:443` is valid. `dns:53,quic:53` requests two decoders for
the same datagrams and returns exit 2. Use decimal ports 1 to 65535
without leading zeros. The same profile can have several ports. If
both endpoint ports match a binding, the packet increments
`ambiguous_ports` and produces no event.

Choose the MQTT level sent in CONNECT. A mismatch counts as unsupported
and prevents decoding broker replies on that connection. To see guest
name resolution, both broker connections and the QoS 2 exchange together,
use the [MQTT guest trace](../../../examples/streams/mqtt/).

```sh
gzip -dc examples/streams/mqtt/exchange-6.pcap.gz |
  build/inspect/inspect /dev/stdin --timeline dns:53,mqtt5:1883
```

The 22 MQTT controls retain request and response packet references.
Topic names, client identifiers and message bodies stay out of the report.
The summary counts CONNECT and PUBLISH packets across both MQTT profiles,
including any topic alias limits.

## Filter application events

One `--where` expression can select events from several applications.
This example selects the DNS retry answer and the HTTP responses in
the guest trace.

```sh
gzip -dc examples/resources/dns/resources-4.pcap.gz |
  build/inspect/inspect /dev/stdin --timeline dns:53,web:18184 \
    --where 'dns.response_to || web.response.status>=200'
```

Each row sees only its own event plus the packet and flow fields.
`web.response.status=404 || proxy.response.code=403` can select either
kind of reply with the appropriate bindings. A single comparison needs
one decoder that can supply both operands. An unbound application
field returns exit 2 before any output. A missing field fails its
comparison. For instance, `!web.request` also matches TCP control rows.
Use `web.response` to select only HTTP responses.

| Expression | Packet selection for `--stats` and `--interval` |
| --- | --- |
| Only packet and flow fields | Every matching capture packet, including ACKs |
| Includes application fields | Each frame producing at least one matching event, counted once |

Packet-only filters read DNS fields in the original frame. When a
predicate includes application fields, it can also inspect each
completed DNS message. For example, `dns.tcp.length && dns.id=469`
selects messages from the guest's TCP retry. A message and FIN sharing
one packet have distinct fields, and their filters run independently.

Text predicates are available for fields such as `mqtt.topic`,
`tls.handshake.extensions_server_name` and `web.response.request_path`.
A [linked response predicate](events.md#match-responses-by-request-host-and-path)
can retain one short request per connection and up to 128 longer or
additional requests per [decoder group](busy.md). Missing history
increments `omitted_responses`
and returns exit 4, including for a negated predicate. The JSON report
omits application strings and payloads. Timing, message sizes and
selection itself can still reveal activity. Use `--decode NAME PORT`
for single-service projections and diagnostics.

The [differential checks](../../../tests/differential/timeline-filters.mk)
compare packet selections to TShark on a synthetic workload and
recordings from independent peers.

## Include nearby events

Use `--around SECONDS` to see what happened on other connections before
and after a matching event. The required `--where` expression picks
the anchors. The report includes each event within the inclusive radius
once, in original capture order, even if clocks run backward or several
windows overlap. Time proximity cannot establish a causal link.

```sh
gzip -dc examples/resources/dns/resources-4.pcap.gz >build/guest-4.pcap
build/inspect/inspect build/guest-4.pcap --timeline dns:53,web:18184 \
  --around 0.1 --where 'dns.tcp.length || web.request'
```

In this recording, UDP packet 11 precedes the TCP DNS question at
packet 17 by 99,227 microseconds. Both appear. Packet 10 lies outside
the radius. A later HTTP response at packet 52 appears 246 microseconds
after the GET at 50. To restrict what the report **displays**, add
`--tsv` before `--around`.

```sh
build/inspect/inspect build/guest-4.pcap --timeline dns:53,web:18184 \
  --tsv tcp.stream,dns.id,web.request.method,web.response.status \
  --around 0.1 --where 'dns.tcp.length || web.request'
```

TSV inserts the following four fields after `reorder_source`. JSON
includes them on each emitted event. **A predicate can include rows
that do not match it** when `--around` is present. Explicit text or
byte columns also apply to those rows.

| Field | Interpretation |
| --- | --- |
| `window_match` | 1 for a matching event and 0 for context, even on the same packet |
| `window_anchor` | The matching event's own packet, or the nearest matching packet for context. Equal distances prefer the earlier timestamp and then the smaller packet number. |
| `window_delta_ticks` | Event time minus anchor time in ticks. Negative means earlier. |
| `window_resolution` | Capture resolution code. A tick is 10 to the power of the negated code in seconds below 128, or 2 to the power of 128 minus the code otherwise. |

Only timed events on the same section, interface, cooked device and
resolution can share a window. Untimed matches stand alone, without
tick or resolution values. Specify a positive decimal radius with up to
nine fractional digits. Comparison uses [exact capture ticks](../../../analysis/statistics/README.md#time-windows),
including fractions finer than one nanosecond. The summary distinguishes
`window_matches`, `window_context`, `window_timed_packets` and
`window_untimed_matches`.

The first pass records up to 65,536 timed anchor packets. Several
matching messages in one packet need only one entry. A second pass
decodes from fresh state and verifies the capture before each read
is used. The anchor table reserves 3 MiB and [read checks](../file_checks.omg)
reserve another 3 MiB. Pages become resident as needed. Decoder state
is released between passes. No payload rows are buffered for later printing.

A pipe fails with exit 3. Anchor, read-check or flow limits give exit 4.
Unresolved fragments under `--reassemble` and incomplete queues under
`--reorder` give exit 9. All these first-pass failures withhold the TSV
heading and all rows. A changed input during replay gives exit 18 and
may leave a verified prefix. Always check the status. Use
`--reassemble`, `--reorder`, `--decoders` and `--flows` after the
radius. Aggregate in a separate command. To save these conversations,
see [context export](#save-the-flows-behind-a-time-window).

[Reproduce the comparison](../../../tests/differential/timeline-window.mk)
with `make -f tests/differential/Makefile timeline-window`. It checks
the two guest recordings against TShark rows and exercises clock ties,
very fine resolutions, missing timestamps and the full anchor table.

## Export a table of matching events

Use `--tsv` with one to sixteen comma-separated columns. The table
starts with `packet`, `kind`, `service`, `port`, `from_client` and
`reorder_source`. These identify the row even when several messages
complete on one packet. The named columns follow in command order.
A missing field leaves its cell empty.

```sh
gzip -dc examples/resources/dns/resources-4.pcap.gz |
  build/inspect/inspect /dev/stdin --timeline dns:53,web:18184 \
    --tsv tcp.stream,dns.id,dns.response_to,web.response.status,web.request_in \
    --where 'dns.response_to || web.response.status>=200'
```

The first data row names DNS response packet 19 and its request in
packet 17. The last names HTTP response packet 101 and request 32.
The [TSV comparison](../../../tests/differential/timeline-table.mk)
also checks out-of-order guest traffic against TShark. On Linux x86-64,
the 32,768-row comparison used 3,216 KiB peak RSS with a 3 MiB stack.

**Explicit text or byte columns can reveal sensitive data.** Text
such as `web.response.request_path` or `mqtt.topic` uses the usual
[byte escapes](events.md). Raw `tcp.payload`, `udp.payload` and
`frame.bytes` columns include the requested captured bytes in hex,
which can include credentials and URL queries. With `--reorder`
those bytes come from the delivery frame.

TSV replaces the JSON rows and summary. Check the exit status even
after receiving rows. Use `--stats` and `--interval` separately.

## Save flows behind matching events

`--capture-flows` writes both directions of each recognized UDP or TCP
conversation with at least one matching row. Start with a seekable
capture and use a separate destination. This example keeps DNS
datagrams and one TCP connection from a guest with reordered requests.

```sh
make -f tests/differential/Makefile timeline-flows
build/inspect/inspect build/differential/reorder/reordered-4 \
  --timeline dns:53,web:18184 --capture-flows --reorder --flows 8192 \
  --where 'udp || (tcp.stream=1 && web.request.method=GET)' >build/guest-flows.pcap
build/inspect/inspect build/guest-flows.pcap --timeline dns:53,web:18184 --reorder
```

The result has two DNS packets and the entire matching TCP stream,
including the earlier queued suffix, handshake and ACKs. It preserves
capture order. The predicate uses the input's stream and packet numbers.
Reopening this subset assigns the TCP stream number 0. Omitting
`--where` also selects flows with only control events. A pure ACK
without a matching row cannot select a flow on its own.

**A whole conversation can contain credentials and unrelated traffic.**
The [whole-flow metadata and replay checks](captures.md#save-whole-flows-matching-an-event)
apply. Unrecognized fragments may be missing. A UDP tuple can carry
several QUIC attempts. Review the timeline summary for gaps before
export. With `--reorder`, unresolved gaps or contradictory retransmissions
fail before any output. Check the exit code before using the file.
If the input changes during replay, a verified prefix can remain.

## Save the flows behind a time window

Use `--capture-flows --around SECONDS` to keep the conversations that
produced the anchor and context rows. This includes **both directions
outside the time window**, including payloads and unrelated requests.
Treat the resulting capture as sensitive. Preview the same command
without `--capture-flows` to see what selected those conversations.

```sh
gzip -dc examples/resources/dns/resources-4.pcap.gz >build/guest-4.pcap
build/inspect/inspect build/guest-4.pcap --timeline dns:53,web:18184 \
  --capture-flows --around 0.1 --where dns.tcp.length >build/fallback.pcap
```

The guest recording illustrates how the radius affects selection.

| Radius | Entire conversations saved |
| --- | --- |
| `0.001` | TCP DNS |
| `0.1` | TCP DNS and the earlier UDP exchange, including packet 10 outside the radius |
| `0.25` | Both DNS flows and the first HTTP connection, whose SYN falls within the window |

Only an event can bring a conversation into the selection. An ACK alone
inside the window cannot. An untimed match still selects its own flow.
The [whole-flow metadata rules](captures.md#save-whole-flows-matching-an-event)
apply. For fragmented traffic add `--reassemble` after the radius to
retain all contributing original records. Add `--reorder` after that
for queued TCP segments.

One pass indexes matching times. The second checks the input and marks
conversations. A third verifies the same chunks again while copying.
This reuses the [time window](#include-nearby-events) and flow tables.
If the second pass detects a change it writes nothing. A change during
the third can leave a verified prefix. Check the exit status before
using the result. The [comparison](../../../tests/differential/timeline-window-flows.mk)
uses TShark and editcap for both address families and checks the exact
prefix on a file changed during output.

## Trace server-sent events

Choose `sse` for a cleartext HTTP/1.1 EventSource service. A blank line
dispatches each event while the response can still be open. Use `web`
on a separate port for ordinary HTTP requests and replies. A binding
assigns a single profile to the TCP port.

```sh
make -f tests/differential/Makefile timeline-sse
build/inspect/inspect build/differential/timeline/event-streams \
  --timeline sse:18181,mqtt:19883,web:38080 \
  --tsv sse.event,sse.id,sse.data_length,mqtt.topic,web.request.path \
  --where 'sse.number || mqtt.topic || web.request.path'
```

This [replay](../../../tests/differential/timeline-sse.mk) includes six
events in five delivery frames. The last two share packet 85 and the
same event ID. The last event has zero data bytes. Use `sse.number`
to include it or `sse.data` for nonempty data. The summary separates
`sse_ended`, terminal HTTP 204 replies (`sse_stop_204`) and
`sse_discarded_tails`. A response ending before a blank line can
contribute a discarded tail without dispatching another event.

## Distinguish tunnels and messages

Use `proxy` on a plaintext proxy connection. Each `proxy_response`
carries the request packet, reply packet, destination port and status
code. TLS records inside accepted tunnels carry the same references.
The profile does not decrypt the tunnel.

For WebSockets choose the HTTP version on that port. In HTTP/1.1,
`websocket_frame` rows point to the paired Upgrade packets. In HTTP/2,
the pair of `tcp.stream` and `http2.streamid` identifies a tunnel.
A single connection can carry several overlapping tunnels and refusals.

```sh
gzip -dc tests/differential/websocket2/peer.pcap.gz |
  build/inspect/inspect /dev/stdin --timeline websocket2:38086
```

The [Node peer](../../../tests/differential/websocket2/) opens streams 1
and 3 and refuses stream 7. Its 11 WebSocket frames include six controls
and four complete messages. The summary distinguishes TCP `controls`
from `websocket_controls` and `websocket2_controls`. The application
totals count events before filtering. A WebSocket message spanning
frames contributes one completed message. Tunnel offers, outcomes and
frame rows each count as one event.

`websocket2_resets`, `websocket2_invalid` and `websocket2_limits` track
HTTP/2 tunnel outcomes separately from TCP sender outcomes. The shared
pool holds 128 active HTTP/2 tunnels per [decoder group](busy.md). Exhaustion sets `exhausted=1`
and returns exit 4. For a single service use `--decode websocket2 PORT`
to see the full breakdown by outcome.

## Count packets and events by service

Add `--stats` after the bindings. The result has one `service_statistics`
row per binding in command order and a final `timeline_summary`. Empty
bindings still get a row.

```sh
gzip -dc examples/resources/dns/resources-4.pcap.gz |
  build/inspect/inspect /dev/stdin --timeline dns:53,web:18184,tls:443 --stats
```

The guest sends or receives 12 DNS frames and 81 web frames. There are
8 DNS events and 16 web events. The guest uses no TLS on port 443.

| Field | Meaning |
| --- | --- |
| `observed_packets`, `observed_conversations` | Tracked packets and flows for this service before applying `--where` |
| `conversations`, `packets` | Distinct selected flows and matching frames, including ACKs and retransmissions |
| `client_packets`, `server_packets` | Packets to and from the service port |
| `tcp_packets`, `udp_packets` | Selected frame counts by transport |
| `captured_bytes`, `original_bytes` | Sums of captured and original frame sizes, including link headers |
| `events`, `tcp_controls` | Selected timeline events and the subset reporting a TCP open or close |
| `first_packet`, `last_packet`, `first_time`, `last_time` | Capture-order endpoints of selected packets, omitted for empty selections. An untimed endpoint has a null time |

Try `--stats --where frame.number=16` with the same example. The DNS
row counts one TCP ACK and zero events. Conversely a packet carrying
a reply and FIN can yield two events. The sum of the service event
counts matches `selected` in the final summary. Port ambiguity and
untracked packets appear in that summary only.

## Count services on a shared clock

Use `--interval SECONDS` after the bindings to emit one
`service_interval` row per nonempty service and interval. A frame
can contribute bytes without completing an event.

```sh
gzip -dc examples/resources/dns/resources-4.pcap.gz |
  build/inspect/inspect /dev/stdin --timeline dns:53,web:18184 --interval 0.125
```

All bindings share the clock anchored at the first timed capture packet
on each interface and device, even before a service appears. The first
DNS frame in this example falls in interval 43.

| Index | Service | Frames | Frames with events | TCP controls | Application events |
| ---: | --- | ---: | ---: | ---: | ---: |
| 43 | DNS | 2 | 2 | 0 | 2 |
| 44 | DNS | 6 | 4 | 2 | 2 |
| 45 | DNS | 4 | 2 | 2 | 0 |
| 46 | Web | 4 | 2 | 2 | 0 |
| 47 | Web | 6 | 1 | 0 | 1 |

`packets` counts matching frames, including ACKs. `event_packets` counts
those with at least one event. `events` equals `tcp_controls` plus
`application_events`, including DNS datagrams and individual QUIC long
headers. A message followed by a FIN in the same frame contributes one
packet and two events. `captured` and `original` are decimal strings in
bytes. `first_packet` and `last_packet` retain the capture-order endpoints.

Choose `--stats` for one total per service or `--interval` for buckets.
Both accept `--flows` and `--where`. See [clock boundaries](intervals.md#read-an-interval-start)
for exact starts, long gaps and the signed `index`. Add late rows to
the corresponding service, port, section, interface, device and index.
Untimed rows have null indices and starts.

The reader keeps one open interval and one untimed group per binding
on up to 64 clocks. The terminal summary shows `scanned`, selected
`interval_packets`, `interval_late`, `interval_untimed` and counts of
omitted packets and events. A missing clock or counter overflow makes
`exhausted` nonzero and returns exit 4. The
[streaming comparison](../../../tests/differential/service-intervals.mk)
requires output before EOF and checks 14 fields per interval against
TShark. A Linux x86-64 run with a 3 MiB stack used 2,964 KiB peak RSS
for 32,768 PING commands spanning 257 intervals.

## Interpret ordering and limits

`section`, `interface` and `packet` identify the original input.
`frame.time_epoch` is an exact decimal string or null. Time ties and
backwards steps preserve capture order. `time_reversed` marks a clock
step behind the previous service packet on the same interface when
the two are adjacent among matched packets. Clock comparisons happen
before filtering, including ACK-only packets.

Each event reports `service`, `port` and `from_client` based on the
chosen binding. TCP SYN and SYN-ACK appear before messages, FIN and RST
after them. They use `kind=tcp_control` and numeric `tcp.flags`. Ordinary
ACKs produce no row. A packet can complete several messages. The
[recent-repeat checks](events.md#check-recent-retransmissions) suppress
verified payload duplicates. A sequence gap or conflict can stop one
sender. Add [`--reorder`](reordering.md#mix-services-in-capture-order)
before `--flows` or `--where` to hold future TCP segments. UDP and TCP
control rows retain their capture positions. A message emitted while
releasing queued bytes can name an earlier `reorder_source`, even
when that packet is outside the filter. Unresolved or disputed TCP
data returns exit 9.

The final row counts events before filtering and rows selected. It
also reports ambiguous ports, missing or reversed times, untracked
traffic, short QUIC headers and TCP sender outcomes. The default 4,096-flow
table includes unrelated traffic to preserve numbering. Use
[`--flows N`](events.md#inspect-services-in-busy-captures) before `--where`
to track more ranks while retaining 4,096 shared decoder slots. Add
[`--decoders N`](busy.md) before `--flows` to retain more active
service conversations. Decoder tables use zeroed virtual memory and belong only to this invocation.
Pressure returns exit 4 with `exhausted=1` in the summary when available.
Earlier rows can already have reached stdout. Check the exit code
and the terminal counts before relying on completeness.

A Linux x86-64 build reserved about 99 MiB of address space while
waiting for a pipe. GNU time measured 3,344 KiB peak resident memory
on the six-service capture, 3,216 KiB on the
[combined tunnel captures](../../../tests/differential/timeline-tunnels.mk)
and 21,264 KiB on the 4,097-flow test.
These are single runs. More active decoders can touch more pages.

Run `make -f tests/differential/Makefile service-statistics timeline-table timeline-sse` for the
[guest and peer comparisons](../../../tests/differential/timeline.mk).
