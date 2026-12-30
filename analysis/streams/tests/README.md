# Stream evidence tests

Start with the [protocol table](../README.md#find-a-decoder-and-a-regression).
Each file owns a test group in the [package build](../build.omg).
[Support](support.omg) constructs small TCP segments and HTTP batches
for the HTTP and WebSocket tests. It carries no live socket authority.

[Diagnosis tests](diagnosis.omg) exercise sequence wrap, first failure,
overlap certainty and HTTP/2 frame evidence. The
[offline comparison](../../../tests/differential/web-expert.mk) checks
the corresponding packet references and wire reset code.

Run these commands from the repository root.

```sh
make check-analysis/streams
make check-tools/inspect inspect
make -f tests/differential/Makefile replay-events
make -f tests/benchmarks/capture/Makefile records long-http
```

The first command compares native and Psi outcomes. The inspector tests
check field selection and reporting. The final two commands require
TShark, editcap and jq. They check real packet IDs, retransmissions,
source order and complete messages spanning many packet buffers.

When a parser rejects a message, identify the layer that stopped.

- [TCP sequence acceptance](../ordered.omg) rejects a gap before any
  protocol-specific parsing. [TLS tests](tls.omg) exercise gaps, FIN,
  wrap, retransmission and [certificate spans](../certificates.omg) across shared and split records.
- [HTTP/2 tests](http2.omg) correlate independent streams through 103
  responses, fragmented trailers, resets, duplicate IDs and a full
  [pending table](../h2_exchanges.omg).
- [HTTP framing](../../../protocols/http/) checks lengths. [Object
  tests](http_objects.omg) check that a bad suffix prevents export.
- [WebSocket tests](websocket.omg) split a Unicode character across
  masks and interleave a ping. A truncated or invalid suffix must clear
  the catalog. [Replay the independent peer](../../../tests/differential/ws-peer.mk)
  with `make -f tests/differential/Makefile websocket-messages`.
- [MQTT tests](mqtt.omg) check PUBLISH spans, empty and binary payloads,
  refused sessions and a trailing packet after DISCONNECT. Exchange
  tests reuse an ID across simultaneous publishers, complete QoS 2 in
  stages and exercise repeated or disputed IDs and the queue bound.
  [Mosquitto replay](../../../tests/differential/mqtt-peer.mk) covers
  multi-segment publications and explicit topic output. MQTT 5 tests
  exercise a split CONNECT, AUTH before CONNACK, a failed QoS 2
  exchange, alias replacement and capacity. Publication tests reuse the
  same alias in opposite directions and refuse an unresolved alias in
  the second stream. [Compare with TShark](../../../tests/differential/mqtt5-peer.mk)
  using `make -f tests/differential/Makefile mqtt5-events`.
- [DNS tracking](../dns_timeline.omg) can lose reply history after a
  bounded queue fills. [DNS tests](dns.omg) distinguish a missing
  request from ambiguous candidates.
- The [command comparisons](../../../tests/differential/events.mk)
  independently check event fields and privacy at the output boundary.
