# From capture packets to queryable events

For `inspect FILE --decode NAME PORT`, start at `decode` in
[selection_options.omg](../../command/selection_options.omg). [observed.omg](../../../../analysis/query/observed.omg)
resolves `NAME`. [events.omg](../events.omg) checks that filters and selected
columns apply to this protocol. Its `dispatch` binds one
[Profile](profile.omg) and its storage for the duration of the scan.

For [midstream reports](../../guides/events.md#start-without-a-captured-handshake),
[midstream.omg](midstream.omg) binds the history and parser to the same
first visible segment. [Delivery](delivery.omg) keeps these origins
separate for opposite directions. The TLS adapter keeps an inferred
direction opaque and the DNS adapter validates each TCP message before
correlating it.

For `--timeline`, [service bindings](../../command/services.omg) check each
filter term and projection against the available profiles. The shared
[timeline dispatcher](../timeline/dispatch.omg) chooses one application
per flow. [Transport events](../timeline/transport.omg) retain their
capture positions when queued TCP payloads arrive out of order.
[Table output](../timeline/table.omg) identifies and scopes each TSV row.
[Summary output](../timeline/summary.omg) checks completeness for both
formats. For [time windows](../../guides/timeline.md#include-nearby-events),
[around.omg](../timeline/around.omg) runs two checks on the same file
descriptor. Each pass uses independent parser and transport histories.
The shared [selection plan](flows.omg) retains a bounded sorted index
of matching packet times and checked input chunks. For [context export](../../guides/timeline.md#save-the-flows-behind-a-time-window),
[stream.omg](stream.omg) marks conversations on the second scan, then
verifies the same chunks again to export their original records.
See [mixed queries](../../guides/timeline.md#filter-application-events).

[plans.omg](plans.omg) sizes the scan table and allocates only the selected
exchange plan before entering [stream.omg](stream.omg).
When `--reassemble` is present, [datagrams.omg](datagrams.omg) submits
the completed IP packet at the final fragment's capture position. The
[TCP queue](delivery.omg) also remembers contributors to a queued segment.
For whole-flow export, [fragment_flows.omg](fragment_flows.omg) resolves
the preceding physical fragments to the completion's conversation slot.
The reader allocates separate pages for reporting state and the
[conversation index](../../../../analysis/conversations/listing.omg).
When `--flows` increases the global index beyond 4,096 slots or the
caller requests [`--decoders`](../../guides/busy.md),
[decoder_slots.omg](decoder_slots.omg) maps only port-matched application
flows to their fixed storage. The compact table keeps global slots in
insertion order for binary lookup. A skipped conversation cannot acquire
another decoder's history on a later packet. `locate` maps each
decoder slot to a group of 4,096 conversations and a local sender
pair. The decoder, overlap history and queue all use the same group.
A profile's `total` adds to shared counts once per visited group.

The `tcp` profile also maps [sequence histories](../../../../analysis/tcp/sequence.omg)
and [payload coverage](../../../../analysis/tcp/coverage.omg)
in groups of 64 flows. Its `--flows N` option sizes both tables. The
reader releases all three allocations on success or error. Its
`--tcp` shortcut selects all ports. Both paths keep ACK-only packets
and repeated segments, so they require a capture-order scan.
[delivery.omg](delivery.omg) handles the optional
[`--reorder` queue](../../../../analysis/streams/reorder/queue.omg) and
labels the packet that releases a queued suffix. Before dispatching
application payloads it checks each direction's [recent byte history](../../../../analysis/streams/recent.omg).
[retransmissions.omg](retransmissions.omg) counts exact repeats,
verified prefixes and unresolved overlaps. The original packet report
remains available to predicates. The adapter receives only new bytes.
TCP analysis, UDP and ordered full replay skip this step.

For `--latency`, [latency.omg](latency.omg) selects final responses
or linked ACKs after filtering and renders the [distribution](../../../../analysis/statistics/latency.omg).

For `--interval`, [interval.omg](interval.omg) adds the selected event
count once per capture packet to the [interval series](../../../../analysis/statistics/interval.omg).

For `--capture` and `--capture-names`, [input.omg](../../input.omg)
returns one complete capture record at a time, including metadata.
The dispatcher compares the number of selected events before and after
each packet. A positive difference triggers [one binary copy](capture.omg)
through the shared [packet writer](../capture.omg). Only the explicit
name mode calls [resolution.omg](../resolution.omg) to retain address
annotations. See the [subset comparison](../../../../tests/differential/event-capture.mk).

For [direct TCP links](../../guides/captures.md#save-direct-tcp-references),
[tcp.omg](tcp.omg) collects references after the display predicate
matches. The [packet set](../../../../analysis/tcp/links.omg) marks
each referenced packet even when the earlier row was hidden.
[TCP replay](stream.omg) consults the set without repeating analysis.

For `--capture-flows`, [flows.omg](flows.omg) records one bit per matched
conversation. `passes` in [stream.omg](stream.omg) checks limits
after the first scan, resets the reader and conversation buckets, then
rebuilds the same slots without running event adapters a second time.
[File checks](../../file_checks.omg) verify each positioned read before
its bytes can reach the writer. [Differential checks](../../../../tests/differential/flow-capture.mk)
exercise tuple reuse and repeated interfaces.

For another independent protocol over ordered TCP, follow the
[Git adapter](git.omg) or [RESP2 adapter](resp.omg) and [its split command example](../../guides/resp.md#find-the-message-boundaries).

1. Implement the [pure TCP decoder](../../../../analysis/dissector/tcp.md)
   outside the tool. Its state tracks partial messages for one sender.
2. Assign [query fields](../../../../analysis/query/event_schema.omg)
   and a [profile scope](../../../../analysis/query/#stream-fields)
   for this decoder. Add the profile to capture dispatch in
   [events.omg](../events.omg). Bind the decoder state and its
   implementation to [extension.omg](extension.omg).
3. Implement `Mapping` with five position IDs in order, followed by one
   numeric query field per local code. Keep these IDs increasing.
   [Check the complete mapping](catalog_test.omg) in the tool tests.
4. The common adapter checks transport and direction before decoding,
   handles multiple messages per packet and passes completed fields to
   [the shared renderer](report.omg). Verify both accepted and refused
   inputs against an independent peer.
5. For [diagnostics](../../guides/diagnostics.md), add the profile to
   `EXPERT_PROFILES` in [view.omg](../../command/view.omg) and assign names
   in [findings.omg](findings.omg) and [report.omg](report.omg).
   The extension emits at most one terminal issue per sender.

The [QUIC adapter](quic.omg) selects UDP on one service port.
It passes each long header to the flow's [attempt history](../../../../analysis/quic/connection.omg)
and emits the observations in wire order. Use the [clear-header comparison](../../../../tests/differential/quic-flight.mk)
to trace coalesced headers, timing, conflicting IDs and truncated inputs.

With `--attempts`, [quic_attempts.omg](quic_attempts.omg) retains
a [summary](../../../../analysis/quic/attempt.omg) for each linked
opening. It shares the [deferred report contract](profile.omg) with
DNS fallback. In [events.omg](../events.omg), `retained_scan` checks
the capture result and all history budgets before calling `finish`.
Only these profiles need to retain evidence for an EOF report.

The [DNS fallback adapter](dns_fallback.omg) receives both TCP and UDP
packets. It reuses [UDP question tracking](../dns.omg) and the TCP
framing helpers in [dns.omg](dns.omg). After both transports reach EOF,
the [report](../dns_fallback_report.omg) renders completed and unresolved
links from the [candidate table](../../../../analysis/joins/fallback.omg).
[These tests](../../../../tests/differential/dns-fallback/README.md)
trace the corresponding guest packets. With `--capture-exchanges`,
the first scan builds a [packet selection](../../../../analysis/joins/fallback_packets.omg)
from all selected TC candidates. [Verified replay](stream.omg)
checks each UDP packet number and each TCP sender separately.

For DNS `--capture-exchanges`, [dns.omg](dns.omg) gives [dns_exchanges.omg](../dns_exchanges.omg)
each question and reply. The DNS correlator returns the transient slot
of a unique question.

For MQTT `--capture-exchanges`, [mqtt.omg](mqtt.omg) sends each tracked
control and the queue's transient slot to the same
[range index](../exchange_ranges.omg). An intermediate QoS 2 control
keeps a link to the previous range. The terminal reply can select all
earlier stages. DNS and MQTT replay a separate list per sender in
capture order, even when replies completed out of request order.
[Peer comparisons](../../../../tests/differential/mqtt-exchanges.mk)
select each stage of a split publication independently.

For the [mixed HTTP profile](../../guides/web.md), [web.omg](web.omg)
runs the existing HTTP decoders through the shared initial TCP segments
until the client bytes distinguish HTTP/2. On selection it returns
unused provisional scratch to the other parser. [web_fields.omg](web_fields.omg)
renders the same fields for either protocol, using the regular query
catalog, text capture and output views. The capture-wide limits of the
underlying decoders still apply. For mixed exchange export,
[plans.omg](plans.omg) borrows both indexes for the same two scans.
[stream.omg](stream.omg) records and replays separate packet ranges
per version, writes each contributing packet once and checks HTTP/2
history independently of HTTP/1.1 completion.

For [one filtered object](../../guides/objects.md#export-by-transfer-filter),
[web_object.omg](web_object.omg) retains the selected transfer identity.
[stream.omg](stream.omg) rejects empty or ambiguous selections before
replay. The second pass verifies every input chunk and captures the full
selected TCP connection. [objects.omg](../objects.omg) checks the retained
HTTP catalog and [transfer identity](../../../../analysis/streams/object_selection.omg)
before writing the first byte.

For [linked HTTP text](../../guides/events.md#match-responses-by-request-host-and-path),
[requests.omg](requests.omg) checks columns and predicates once to choose
the ordinary scan or a scan with [request slots](../../../../analysis/streams/request_links.omg).
[HTTP/1.1](http.omg) keys a lookup by connection, request ordinal and
completion packet. The large file view reopens the paired request header.
[HTTP/2](http2.omg) uses connection, stream ID and the opening HEADERS
completion packet. Both HTTP/2 views retain the decoded pseudo-headers
so later changes to a dynamic HPACK table cannot alter a past request.

For HTTP `--capture-exchanges`, [http.omg](http.omg) gives [exchanges.omg](exchanges.omg)
each completed HTTP/1 message and its match result. A provisional reply
can match before the request body completes. The final response links
to the request completion packet. The per-connection ordinal distinguishes
requests completed in the same packet. On [replay](stream.omg), each
direction advances its own cursor over selected [packet ranges](../../../../tests/differential/exchange-capture.mk).

For [HTTP/2 exchange export](../../guides/captures.md#save-an-http2-exchange),
[http2_capture.omg](http2_capture.omg) keeps separate frame spans in
each direction. A stream owns all its spans until replay, even after
its active slot is reused. [The comparison](../../../../tests/differential/http2-capture.mk)
checks split headers, shared packets and refusal before any incomplete
exchange is exported.

For `--follow FIRST --large --decode NAME`, the
[capture reader](../large/sources.omg) first proves TCP coverage and
checks every overlap. [Replay](../large/replay.omg) then invokes the
same adapters with ordered payload slices and original packet evidence.
HTTP/1.1 uses [complete message windows](../large/http_events.omg) so
the adapter's field mapping also applies to multi-megabyte bodies.

| When this arrives | Adapter and field mapping | Decoder and state transitions |
| --- | --- | --- |
| UDP datagram on an explicit QUIC service port | [quic.omg](quic.omg) | [Long headers](../../../../protocols/quic/wire.omg) and [attempt matching](../../../../analysis/quic/connection.omg) |
| TCP segment including pure ACK | [tcp.omg](tcp.omg) | [Sequence and windows](../../../../analysis/tcp/sequence.omg) plus [clocks and selective ACKs](../../../../analysis/tcp/feedback.omg) |
| TLS record or hello | [tls.omg](tls.omg) | [Timeline](../../../../analysis/streams/timeline.omg) and [first response clock](../../../../analysis/streams/hello_timing.omg) |
| HTTP CONNECT response and subsequent TLS record | [proxy.omg](proxy.omg) | [tunnel.omg](../../../../analysis/streams/tunnel.omg) |
| HTTP/1 request or response | [http.omg](http.omg) | [web.omg](../../../../analysis/streams/web.omg) |
| HTTP/2 frame or completed header block | [http2.omg](http2.omg) | [h2_timeline.omg](../../../../analysis/streams/h2_timeline.omg), [multiplexed responses](../../../../analysis/streams/h2_exchanges.omg) |
| Length-prefixed DNS message | [dns.omg](dns.omg) | [dns_timeline.omg](../../../../analysis/streams/dns_timeline.omg) |
| MQTT 3.1.1 and 5 | [mqtt.omg](mqtt.omg) | [Framing](../../../../analysis/streams/mqtt_timeline.omg), [reply queue](../../../../analysis/streams/mqtt_exchanges.omg), [properties](../mqtt_properties.omg) and [aliases](../../../../analysis/streams/mqtt_aliases.omg) |
| HTTP/2 WebSocket negotiation and frames | [websocket2.omg](websocket2.omg), [counts](socket_counts.omg) | [Tunnel state and DATA](../../../../analysis/streams/websocket2.omg) |
| HTTP Upgrade followed by WebSocket frames | [websocket.omg](websocket.omg) | [ws_timeline.omg](../../../../analysis/streams/ws_timeline.omg) |
| Server-sent events before HTTP completion | [sse.omg](sse.omg) | [sse.omg](../../../../analysis/streams/sse.omg) |

Each generic event adapter receives plain zero-initialized storage.
[Capture scans](../events.omg) and [replay](../large/replay.omg)
allocate the selected storage in one page buffer and release it after
the scan, including on errors. Keep this storage free of owned resources
that would need separate cleanup. On Linux x86-64, MQTT reserves
7,581,696 bytes for decoder state, including two 1 MiB framing buffers,
a topic sample, the level 5 alias table and the per-flow exchange queues.

[Application findings](findings.omg) project the first terminal transition
of each HTTP, TLS or DNS sender and per-message issues into
[diagnostic rows](../../guides/diagnostics.md).
The adapters pass [pure evidence](../../../../analysis/streams/diagnosis.omg)
to the same output and predicate path as completed messages. The summary
still uses all sender outcomes, even if a filter hides a finding.
[DNS](dns.omg) retains its separate message-relative query path.
[Profile support](../../command/view.omg) drives command validation
and the profile list in `--filters`.

## Trace a result

1. `stream` in [stream.omg](stream.omg) reads the next record.
   `observe` updates the [conversation](../../../../analysis/conversations/observe.omg)
   before checking the port, keeping stream numbers consistent with packet views.
   `Direction` identifies the sender, peer and declared payload length even if
   the capture ends early.
2. The adapter's `consume` processes the TCP segment before filtering.
   A single packet can complete several events. Each one gets that packet's
   number, fields and frame while its start packet may be earlier.
3. [report.omg](report.omg) tests the expression and sends selected events
   to JSON Lines, TSV or [value counts](../values.omg). DNS also supplies
   a separate message report, so [dns.omg](dns.omg) evaluates message-relative
   spans against the reconstructed message.
4. `total` counts sender outcomes after the scan. `finish` in [report.omg](report.omg)
   writes the final summary where applicable and reports output or capacity failures.

For example, a gap detected in [ordered.omg](../../../../analysis/streams/ordered.omg)
stops that sender. Its TLS state contributes to the `gap` count in
the summary, even when a filter hides every record. In replay mode
a missing range instead stops the command before the TSV heading.
The [stream test groups](../../../../analysis/streams/tests/) and
[capture comparisons](../../../../tests/differential/events.mk) cover
these separate failure paths.

## Add an event field

Declare a unique `u16` constant in [stream_fields.omg](../../../../analysis/query/stream_fields.omg)
and increment `ADDITIONAL`. Register the constant in ascending ID order
in `additional_id` in [event_schema.omg](../../../../analysis/query/event_schema.omg).
Define the spelling in `name`, profile in `family` and relevant type
(`flag` or `duration` and `duration_id`). Reference the constant and
`name(id)` wherever possible. Keep the original byte fields in
[observed.omg](../../../../analysis/query/observed.omg) unchanged.
Call `schema.set` in the adapter only when observed. See the
[query API](../../../../analysis/query/README.md#stream-field-ids-and-migration)
for byte caller compatibility. A measured zero differs from a missing
field. Keep private strings behind explicit predicates or projections.
Add a [query test](../../../../analysis/query/tests.omg), an
[adapter test](../../tests.omg) and a [capture comparison](../../../../tests/differential/events.mk).
Run `make check-analysis/query check-tools/inspect inspect` and
`make -f tests/differential/Makefile` from the repository root.
