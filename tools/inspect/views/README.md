# How the inspector chooses a view

For command examples start at the [inspector guide](../README.md).
For a change to the command, start at `dispatch` in [main.omg](../main.omg).
It routes [view options](../command/selection_options.omg) and [follow options](../command/follow.omg).
[Reports](../report.omg) select storage and [packet scans](../packets.omg) handle each record.

| Command or event | First decision | Next owner |
| --- | --- | --- |
| `--fields` or `--filters` | `dispatch` skips opening a capture | [Packet field IDs](../../../analysis/packet/inspect.omg) or [filter catalog](catalog.omg) |
| `--expert` | `emit` diagnoses selected packets | [Findings](../../../analysis/packet/expert.omg) and [JSON rows](expert.omg) and [protobuf](protobuf/findings.omg) |
| `--compare OTHER --align --clocks` | Preserve both original clock records | [Emit exact-pair time differences](comparison/clocks.omg) using [signed epoch arithmetic](../../../analysis/capture/pcapng/epoch.omg) |
| `--compare OTHER --align` | [Retain lookahead through refills](comparison/window.omg) | [Find exact matches](../../../analysis/packet/alignment.omg) and [emit differences](comparison.omg) |
| `--compare` | `compare` checks the second path | [Paired reads and differences](comparison.omg) |
| `--timeline` | [Bind services to ports](../command/services.omg) | [Event dispatch](timeline/dispatch.omg), [controls and datagrams](timeline/transport.omg), [capture clocks](timeline/clock.omg), [service totals](timeline/statistics.omg) and [shared intervals](timeline/intervals.omg) |
| `--timeline --around` | [Collect anchors before fresh replay](timeline/around.omg) | [Find same-clock context](timeline/window.omg) with [exact ticks](../../../analysis/statistics/windows.omg) |
| `--decode` | `decode` checks the protocol and port | [Stream dispatch](events.omg) and [event adapters](events/README.md) |
| `--tcp` or `--decode tcp PORT` | [Allocate per-conversation histories](events.omg) | [Segment fields](events/tcp.omg) from [sequence and window evidence](../../../analysis/tcp/sequence.omg) |
| `--interval SECONDS --sum FIELD,...` | [Read numeric occurrences](../../../analysis/query/numbers.omg) | [Render shared measures](measures.omg) on [each clock](../../../analysis/statistics/measures.omg) |
| Event `--capture` or `--capture-names` | [The event reader](events/stream.omg) asks for metadata as well as packets | [Forward selected records](events/capture.omg) with the ordinary [subset policy](capture.omg) |
| Event `--capture-flows` | [Mark matching conversation slots](events/flows.omg) and [resolve fragment ownership](events/fragment_flows.omg) | [Verify reads](../file_checks.omg) before replay through the same [capture writer](events/capture.omg) |
| `--dns --fallback` | [Observe UDP and framed TCP messages](events/dns_fallback.omg) | [Retain candidates](../../../analysis/joins/fallback.omg) and [render packet links](dns_fallback_report.omg) |
| `--dns --capture-exchanges` | [Identify packets and their DNS clock](udp_capture.omg) | [Correlate unicast DNS](dns.omg) and [retain the unique pair](dns_exchanges.omg) |
| `--decode mqtt PORT --capture-exchanges` or `--decode mqtt5 PORT --capture-exchanges` | [Pair controls per connection](events/mqtt.omg) | [Link earlier stages and replay the selected ranges](exchange_ranges.omg) |
| `--decode dns PORT --capture-exchanges` | [Read framed DNS messages](events/dns.omg) | [Select both sides of each unique match](dns_exchanges.omg) |
| `--decode http PORT --capture-exchanges` | [Collect all messages in each packet](events/http.omg) | [Mark paired request and reply ranges](events/exchanges.omg) for [checked replay](events/stream.omg) |
| Event `--interval` | Count [matching events on each packet](events/stream.omg) | [Completed event and packet bins](events/interval.omg) |
| `--tree --protobuf` | [Select original frames](../packets.omg) | [Packet encoder](protobuf/trees.omg) and [wire primitives](protobuf/wire.omg) |
| `--tcp --protobuf` | [TCP observations](events/tcp.omg) before projection | [Segment encoder](protobuf/segments.omg) and [bounded writes](protobuf/batch.omg) |
| `--conversations --protobuf` | [Select complete conversations](conversations.omg) | [Flow encoder](protobuf/flows.omg) and [external schema](../conversations.proto) |
| `--latency` | Select [stream responses and ACKs](events/latency.omg) or [UDP replies](dns_latency.omg) | [Histogram output](latency.omg) and [observed percentile bounds](../../../analysis/statistics/latency.omg) |
| `--names` or `--capture-names` | `scan` selects a Name Resolution Block | [Address annotations](resolution.omg) and [reader](../../../analysis/capture/pcapng/names.omg) |
| `--capture-headers` | Filter the original frame and [choose a prefix](../../../analysis/packet/headers.omg) | [Rebuild capture records](capture/headers.omg) |
| `--metadata` or `--capture` | `scan` keeps the original record | [Annotations](annotations.omg) or [capture output](capture.omg) |
| `--where` | `filtered` compiles the [expression](../../../analysis/query/display.omg) | [Flow context](selection.omg) and the [selected columns](../../../analysis/query/projection.omg) |
| `--tsv sse.data` | [Borrow the dispatched event](events/sse.omg) | [Compare three text fields](../../../analysis/query/display.omg) and [stream escaped cells](payloads.omg) |
| `--tsv tcp.payload` or another byte column | [Projection](../../../analysis/query/projection.omg) marks explicit byte export | [Captured ranges](../../../analysis/query/contains.omg) and [streamed hex cells](payloads.omg) |
| A packet completes | `emit` requests a packet report or protocol tree | [Field interpretation](../../../analysis/packet/) and [row output](../output.omg) |
| Application `--reassemble` | [Stream scan](events/stream.omg) admits a datagram on its completing record | [Counters and source packets](events/datagrams.omg) travel with [queued TCP segments](events/delivery.omg) |
| `--reassemble` | `emit` hands off fragments before display selection | [Fragment domains and expiry](fragments.omg) |
| `--stats` or `--interval` | `emit` updates [statistics](../../../analysis/statistics/) | [Protocol counts](statistics.omg) or [time intervals](interval.omg) |
| `--values` | `run` chooses compact storage or an explicit capacity | [Field counts](values.omg) for packet or event rows |
| `--ntp` | [Track NTP on each interface](ntp.omg) | [Reject disputed pairs](ntp_exchanges.omg) before [UDP export](udp_capture.omg) |
| `--dns` | `emit` passes the report and selection state | [DNS correlation](dns.omg) |
| `--joins` | [First TCP packet](joins.omg) selects a [DNS snapshot](../../../analysis/joins/) | [Candidate and handshake rows](joins/report.omg) |
| `--conversations` | [Size a listing](../../../analysis/conversations/listing.omg) and assign each packet once | [Filter each identity](conversations.omg) and [record timing](timing.omg) |
| `--conversations --latency` | [Validate the opening](../../../analysis/conversations/timing.omg) while observing every segment | [Count each selected TCP conversation once](handshake_latency.omg) |
| `--endpoints` | [Conversations](conversations.omg) assign packets to scoped tuples | [Endpoint counts](endpoints.omg) |
| `--follow FIRST` | `follow` validates the mode. [Late packet lookup](target.omg) can select a single tuple for replay. | [TCP evidence](conversations.omg), [sequence analysis](sequence.omg) or [application framing](application.omg) |
| `--follow FIRST --tls --certificates` | [Check handshake and record spans](../../../analysis/streams/certificates.omg) | [List the chain or export one DER value](messages.omg) |
| `--follow FIRST --mqtt --messages` | [Check the CONNECT and CONNACK](../../../analysis/streams/mqtt_messages.omg) | [Publication rows, topic and payload bytes](messages.omg) |
| `--follow FIRST --websocket --messages` | [Verify both directions](full.omg) | [List messages and export a selection](messages.omg) using the [WebSocket catalog](../../../analysis/streams/ws_messages.omg) |
| `--follow FIRST --full` | [Both TCP directions](conversations.omg) must be complete | [Application records](full.omg) |
| `--follow FIRST --large` | [Open one file](large/follow.omg) and [index TCP payload locations](large/sources.omg) | [Range ordering](../../../analysis/tcp/ranges.omg) and [byte comparisons and output](large/bytes.omg) |
| `--large --decode NAME` | [Restore sender order and source packets](large/directions.omg) | [Replay verified ranges](large/replay.omg) into the [event adapters](events/README.md) |
| `--large --decode http` | [Frame all complete pairs](large/http.omg) and retain [message locations](../../../analysis/streams/http_history.omg) | [Merge HTTP/1.1 events by original completion packet](large/http_events.omg) |
| `--large --objects` or `--large --object N` | [HTTP object export](large/http.omg) requires complete ranges in both directions | [Window requests and pairing](../../../analysis/streams/object_windows.omg) |
| `--large --http2 --objects` or `--large --http2 --object N` | [Read one frame and retain selected DATA ranges](large/http2.omg) | [Frame windows](../../../analysis/streams/h2_windows.omg) and [stream pairing](../../../analysis/streams/h2_objects.omg) |
| `--objects`, `--object` or `--decoded` | [Object export](objects.omg) validates the exchange | [Optional content decoding](../expansion.omg) |
| `--session [--capacity N] [--index-file PATH]` | Index seekable capture once into [packet index](../../../analysis/conversations/packet_index.omg) with optional persistent [`OMGIDX01`](../../../analysis/conversations/packet_index_wire.omg) reuse | [Session loop](session/session.omg), [index store](session/index_store.omg), and [command parser](session/session_commands.omg) |
| `--stream [--where EXPR]` | Consume non-seekable capture or FIFO in constant memory | [Live streaming view](session/stream.omg) with real-time flow, heuristic and diagnostic JSONL |
| `--decode auto [--port-fallback]` | Classify TCP/UDP payloads port-agnostically | [Heuristic dispatcher](../../../analysis/dissector/heuristic.omg) and [auto view](dissect/auto_decode.omg) |
| `--fingerprints` | Scan TCP handshakes for JA3/JA3S/JA4/JA4S and X.509 | [Fingerprints view](dissect/fingerprints.omg) and [X.509 formatter](dissect/x509_format.omg) |
| `--tunnels` | Decapsulate QinQ, MPLS, GRE, VXLAN, Geneve, VPN, infra and Radiotap | [Tunnel view](dissect/tunnels.omg) over [protocols/tunnel](../../../protocols/tunnel/) |
| `--services` | Dissect gRPC/Protobuf, SSH, Postgres, MySQL, SMB2/3, SMTP/IMAP, SOCKS5, SIP/RTP/DTLS | [Services view](dissect/services.omg) over [protocols/app_wire](../../../protocols/app_wire/) |
| `--follow FIRST --tls (--keylog FILE \| --dsb)` | Validate explicit decryption provider ([decryption.omg](../decryption.omg)) | [TLS 1.2/1.3 decryptor](decrypt/tls_decrypt.omg), [gRPC/DoH app views](decrypt/tls_apps.omg), and [WSS/MQTT-TLS messages](messages.omg) |
| `--decode quic PORT --decrypt` | Derive Initial/Handshake/1-RTT keys via provider boundary | [QUIC v1/v2, DoQ & HTTP/3/DoH decryptor](decrypt/quic_decrypt.omg) over [analysis/quic/http3.omg](../../../analysis/quic/http3.omg) |

## Trace a rejected output

A packet has its own dissection status. The process exit code describes
the capture or requested operation. To see the distinction, run
`inspect tools/inspect/fixtures/http2.pcap --follow 1 --http2 --object 3`.
The capture holds two complete responses. The [object selector](objects.omg)
rejects the absent third response with exit 11 before writing any bytes.
The [object checks](../../../tests/differential/http2-objects.mk) cover both
the successful responses and this refusal.

## Check a change

- [Inspector tests](../tests.omg) exercise rendering and field selection.
  [Command checks](../../../tests/inspect.mk) exercise native arguments,
  exit codes and output against [fixtures](../fixtures/).
- [Offline comparisons](../../../tests/differential/) cover packet
  evidence, [filters](../../../tests/differential/query.mk),
  [events](../../../tests/differential/events.mk) and
  [stored representations](../../../tests/differential/encoded.mk).
- [Capture benchmarks](../../../tests/benchmarks/capture/) check streaming
  and storage limits. The [build plan](../plan.omg) lists host services.
  [Default](../build.omg) and [decoder-enabled](../decoded.omg) builds
  bind their content providers separately.
