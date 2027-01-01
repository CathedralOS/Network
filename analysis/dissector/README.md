# Extend dissection

Choose [TCP messages](tcp.md) for ordered byte streams or the UDP
contract below for a single datagram.

## UDP observations, version 1

Import `{network_dissector}/udp.omg`. This pure Omega source contract
lets a packet consumer add an application decoder without giving it a frame,
a packet report or an I/O handle. It covers one IPv4 or IPv6 UDP payload
at a time. The application links trusted decoder source at build time.
The interface provides no dynamic loading or process isolation.

The public schema, context, field, evidence and status types carry
explicit reflection numbers. Serialize only the first `count` entries of
the evidence array. The member numbers describe the record structure,
while the decoder assigns the field codes and spans inside each record.
See [the separate reflection consumer](../../tests/schema/tests.omg).

## Implement a decoder

1. Keep the wire parser independent. [NTPv4](../../protocols/ntp/wire.omg)
   reads bytes without knowing about packet fields.
2. Give the observation package a `Schema` with version 1, a nonzero UDP
   port, a layer ID and a contiguous interval of field IDs. Local codes
   start at one. `id(schema, code)` maps them to the interval and returns
   zero for an invalid code. Use `distinct` to reject overlapping schemas.
3. Implement `Decoder::read` as in [the NTP adapter](../ntp/observe.omg).
   Check `matches(schema, context)` before decoding. Either port can match.
   The slice starts just after the UDP header. Its length can be less than
   `context.declared`, the payload length implied by the UDP header.
4. Set the captured header length and use `add` for at most 16 numeric
   observations. Each carries a payload-relative offset and a nonempty
   byte span. Fields may repeat or share bytes. The value is a u64.
   Preserve wire order. `add` signals `Limit` on exhaustion.
5. Test the decoder independently and check `valid` before accepting a
   result. This checks routing, lengths, count, codes and every span.
   The decoder owns protocol semantics and value correctness.

| Status | Meaning |
| --- | --- |
| Declined | No observation. Header and field count must both be zero. |
| Complete | Supported profile, all declared bytes present. |
| Short | Capture ends before the declared payload length. |
| Invalid | Impossible structure or length in the observed protocol. |
| Unsupported | Recognized traffic outside the implemented profile. |
| Limit | Decoder resource budget exhausted. |

## Attach a private decoder

Use [the packet adapter](../packet/extension.omg) with a report from
`inspect` or `inspect_tree` and the same frame. The executable example in
[`private_extension`](../packet/tests.omg) uses UDP port 9999 and a
four-byte message. Private layers 27–31 and field IDs 32768–65535 stay
separate from built-in additions. Validate the schema with `private_schema`.
UDP ports 53, 123, 443, 3478 and 5353 are assigned. Existing DNS and DHCPv4 handling and
the linked NTP, QUIC and STUN adapters take precedence over private decoders.

1. Call `payload(@report)`. Require `available`, a matching schema and
   `offset <= end <= frame.length` before slicing. The body excludes
   IP and link padding. Fragments must have been reassembled first.
2. Call your decoder with the returned context and
   `@frame[offset..end]`. Check `attach(@mutable report, schema, @result)`.
   It validates the complete result and capacity before changing the report.
   `Applied` publishes one UDP child, translates spans to frame offsets and
   propagates status. `Skipped`, `Rejected` and `Full` leave the report
   unchanged. One payload can have at most one extension.
3. Read private fields with `field(@report, id, occurrence)`. Your consumer
   owns private names. The standard inspector exposes only its source-linked
   catalog. To include an adapter there, assign public IDs, link it and
   map names in [profiles.omg](../packet/profiles.omg), expose its layer in
   [layers.omg](../packet/layers.omg),
   and register the presence filter in [catalog.omg](../query/catalog.omg).

Run `make check-analysis/dissector check-analysis/packet` from the root.
The tests cover colliding ranges, invalid versions, wraparound, short
captures, malformed evidence, link padding, capacity and duplicate attachment.

## Opt-in heuristic protocol detection

[heuristic.omg](heuristic.omg) classifies TCP and UDP payloads
independent of port numbers (`reaches none`) for TLS (including ALPN
negotiation), HTTP/1.x (including `101 Switching Protocols` Upgrade to
WebSocket or `h2c`), HTTP/2 preface, QUIC v1/v2, SSH banners,
PostgreSQL v3 (`SSLRequest` / `StartupMessage`), Redis RESP, WireGuard,
DNS, MQTT, and STUN. Every `Detection` records explicit dispatch
provenance (`none`, `port`, `heuristic`, or `negotiated`) and proves
that any `detail_offset..detail_offset + detail_length` span stays
inside the supplied payload bytes.

## Streaming TCP reassembly for L7 dissectors

[service_stream.omg](service_stream.omg) provides a pure (`reaches none`),
formally verified bounded directional TCP byte-stream reassembler
(`STREAM_SLOTS = 32` directional 5-tuple slots of `STREAM_CAPACITY = 8192`
bytes each) for framed L7 dissectors (`tools/inspect --services`:
gRPC/HTTP/2, PostgreSQL v3, MySQL, SMB2/3, and SSH-2). It proves
`used <= STREAM_CAPACITY`, exact byte-count conservation and segment-counter
reset on `consume_prefix`, non-mutation on exact TCP retransmissions
(`APPEND_DUPLICATE`), partial sequence overlap trimming, 32-bit sequence
wraparound, forward-gap resync with buffered-fragment accounting
(`stream_gaps`), and fail-closed overflow reset (`stream_overflows`).


