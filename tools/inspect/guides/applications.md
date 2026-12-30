# Read application records from a TCP stream

[Inspector guide](../README.md) · [Exit codes](../README.md#exit-codes) · [Code paths](../views/README.md)

Choose a [TCP conversation](tcp.md) before using these modes. The [bounded reader](../views/application.omg) and [complete stream reader](../views/full.omg) report different levels of evidence. For HTTP response bytes, use [object export](objects.md). Run commands from the Network root.

- [HTTP/2 with prior knowledge](#http2-with-prior-knowledge)
- [Visible TLS handshake metadata](#visible-tls-handshake-metadata)
- [Export visible server certificates](#export-visible-server-certificates)
- [DNS over TCP](#dns-over-tcp)
- [MQTT 3.1.1](#mqtt-311)
- [MQTT 5 controls](#mqtt-5-controls)
- [Export MQTT publications](#export-mqtt-publications)
- [Complete HTTP and WebSocket streams](#complete-http-and-websocket-streams)
- [Export WebSocket messages](#export-websocket-messages)
- [Complete DNS streams](#complete-dns-streams)
- [Longer TLS and HTTP/2 streams](#longer-tls-and-http2-streams)

## HTTP/2 with prior knowledge

```sh
build/inspect/inspect tools/inspect/fixtures/http2.pcap --follow 1 --http2
```

Select a cleartext connection with client A and observed SYNs. Inspect the
frame type, stream ID, flags, unpadded content range, packet attribution
and per-direction stop reason. To isolate one request and its response,
pipe the output to `jq 'select(.kind=="http2" and .stream_id==13)'`.
Offsets are relative to the beginning of the corresponding TCP direction.
The application window is 4096 bytes and 32 frames per direction. The
[frame reader](../../../protocols/http2/) preserves frame boundaries even
after an HPACK failure. At END_HEADERS check hpack for decoded, invalid,
limit or unavailable. Decoded summaries include field, indexed and
never-indexed counts, dynamic table occupancy and recognized methods or
status codes. Header names, paths and arbitrary values are omitted.

## Visible TLS handshake metadata

Run `build/inspect/inspect tools/inspect/fixtures/hello.pcap --follow 1 --tls`
for TLS 1.3 or change 1 to 14 for TLS 1.2. The first handshake record in
each direction can include a hello summary. Check hello for complete,
incomplete, invalid, limit or other before consuming fields. A hello can
span several records. hello_end is the exclusive TCP offset and
hello_end_packet is the final contributing packet.

The TLS 1.3 example carries the legacy version 771 and the supported
version 772. ALPN flags and offered versions report only the extensions
visible in the hello. TLS 1.3 carries server ALPN in encrypted extensions,
so its absence here says nothing about the selected protocol. The inspector
reports SNI length without printing the host, session ID or random bytes.

A TLS control record also carries `control_status`. A visible alert
includes `alert_level`, `alert_description`, `alert_fatal` and
`close_notify`. A visible cipher change has `change_cipher_spec:true`.
See [alert filters and status codes](events.md#diagnose-visible-tls-alerts)
for an example across multiple conversations.

## Export visible server certificates

```sh
build/inspect/inspect tools/inspect/fixtures/hello.pcap --follow 14 --tls --certificates
build/inspect/inspect tools/inspect/fixtures/hello.pcap --follow 14 --tls --certificate 1 >leaf.der
openssl x509 -inform DER -in leaf.der -noout -subject
```

The catalog lists the server's visible TLS 1.2 X.509 chain in wire order.
Each `tls_certificate` row contains its one-based number, chain count, DER
length, encoded version (2 means v3), serial byte length, server TCP offset
and first and last source packet. `wire_length` spans the DER bytes and
any TLS record headers between them. Only the explicit numbered selection
writes DER, which can disclose identities, names and public keys.

This mode requires complete, undisputed TCP directions up to 1 MiB each.
It checks the [chain envelope](../../../protocols/tls/README.md#tls-12-server-certificate)
and [record framing](../../../analysis/streams/certificates.omg), without
authenticating certificates or examining encrypted data. It supports up to
16 entries, 64 contributing records and a 128 KiB handshake. Limits exit
4 and a TCP gap exits 9. TLS 1.3, absent or malformed server certificates
and unsupported negotiations exit 20. A valid number beyond the observed
chain exits 21. These failures produce no certificate bytes.

## DNS over TCP

```sh
build/inspect/inspect tests/differential/tcp-dns.pcap --follow 1 --dns
```

Use this option for a known plaintext DNS conversation. It applies the
[bounded TCP stream profile](../../../analysis/streams/README.md#dns-over-tcp)
to both directions. Each `tcp_dns` row describes one length-prefixed
message. The offset and length include the two prefix bytes. Payload
length excludes them. The row includes numeric header and first question
metadata. No name or RDATA is exported.

Rows are grouped by direction. Sort by `serial` to follow message delivery
order across directions. The example's two queries finish in packet 4
with serials 1 and 2. Responses arrive in reverse order. Their `request`
values are 2 and 1. Zero indicates no unique match. `ready_packet` can
be later than `end_packet` when a missing segment arrives out of order.
Check the separate `application_end` rows for gaps and parser stops.
For UDP, use `--dns` without `--follow`.

## MQTT 3.1.1

```sh
build/inspect/inspect tests/differential/mqtt.pcap --follow 1 --mqtt
```

The sample contains a subscriber publishing to its own filter through
Mosquitto. Select `jq 'select(.kind=="mqtt" and .type==3)'` for the
six copies of three publications. Use the direction, message ID and
control type together. IDs can overlap across directions.

Each MQTT row gives numeric metadata, TCP stream offsets and the packet
holding the first and last byte. The header counts the fixed byte and
Remaining Length encoding. Payload counts all remaining bytes. PUBLISH
has a separate message range. Name ranges describe client IDs, topics
or the first filter. List summaries show the first code or requested
QoS and entry count. No names, credentials or message contents are
printed. Raw stream export exposes sensitive bytes.

Use the client SYN as FIRST. A supported CONNECT is required before
observing the broker direction. This mode checks framing and sender
roles, without asserting session success or delivery guarantees.
The usual 4096 bytes and 32 units per direction apply. Check each
application_end for missing, invalid, disputed or unsupported data.

For a closed connection with full transport coverage, use the
[complete MQTT profile](../../../analysis/streams/README.md#complete-mqtt-311-records).

```sh
build/inspect/inspect tests/differential/mqtt.pcap --follow 1 --full --mqtt
```

The same numeric control fields and packet origins are available for
up to 1 MiB per sender. Only a valid initial MQTT 3.1.1 CONNECT enables
broker dissection. A 5.0 CONNECT leaves the server bytes unpaired.

## MQTT 5 controls

```sh
gzip -dc tests/differential/mqtt5-peer.pcap.gz >build/mqtt5.pcap
build/inspect/inspect build/mqtt5.pcap --follow 1 --mqtt5
build/inspect/inspect build/mqtt5.pcap --follow 1 --full --mqtt5
```

The same bounded and complete directions support MQTT 5. Require
a level 5 client CONNECT. A broker can send AUTH before CONNACK.
Each `mqtt5` row carries control ranges and selected numeric
[properties](events.md#query-mqtt-5). An alias-only PUBLISH has no
name range. For direction-specific alias resolution and reply timing
use `--follow FIRST --large --decode mqtt5`. To save the resolved name,
use [publication export](#export-mqtt-publications).

## Export MQTT publications

```sh
build/inspect/inspect tests/differential/mqtt.pcap --follow 1 --mqtt --messages
build/inspect/inspect tests/differential/mqtt.pcap --follow 1 --mqtt --topic 3 >topic.txt
build/inspect/inspect tests/differential/mqtt.pcap --follow 1 --mqtt --message 3 >payload.bin
```

This [catalog](../../../analysis/streams/mqtt_messages.omg) lists each
PUBLISH once in sender order, A before B. Use the one-based `number` to
extract a specific occurrence. Number 3 in the example has topic
`local/data` and payload `two`. Number 6 carries the broker's copy.
Topics and bodies are untrusted and potentially sensitive. Both commands
write the selected bytes without a newline. A successful zero-byte result
is a valid empty payload. Check the exit code.

Each `mqtt_message` row reports QoS, fixed-header flags and the packet ID
when present. The full wire span begins at `offset` and covers
`wire_length` bytes. The topic span uses `topic_offset` and
`topic_length`. The application data begins at `message_offset` and
covers `length` bytes. All offsets are relative to the sender's TCP data.
`start_packet` and `end_packet` locate the first and last bytes of the
whole PUBLISH. The listing omits topic names and message contents.

For MQTT 5, select `--mqtt5`. In this example the second publication
has no topic bytes on the wire. It uses alias 1 assigned in the first.

```sh
gzip -dc tests/differential/mqtt5-peer.pcap.gz >build/mqtt5.pcap
build/inspect/inspect build/mqtt5.pcap --follow 35 --mqtt5 --messages
build/inspect/inspect build/mqtt5.pcap --follow 35 --mqtt5 --topic 2 >topic.txt
build/inspect/inspect build/mqtt5.pcap --follow 35 --mqtt5 --message 2 >payload.bin
```

The files contain `local/five` and `two`. The `mqtt5_message` row
reports `topic_alias` and, when the name comes from a preceding
publication, its number in `topic_from_message`. The topic range points
to those original name bytes. The message and packet spans still locate
the selected occurrence. Up to 256 distinct direction and alias pairs
are tracked per conversation. Unknown aliases or values above the
peer's advertised maximum prevent all output. A complete follow keeps
the original topic bytes, so the [streaming](events.md#query-mqtt-5)
512-byte alias retention limit does not apply here.

Use a closed, undisputed TCP connection up to 1 MiB per sender, with A
as the client and a successful CONNACK for the selected version. The inspector verifies
both streams before writing any selection. A gap, malformed trailing
control packet, rejected session or more than 4096 publications blocks
export. Retransmitted MQTT publications remain separate rows. The
inspector does not verify delivery or correlate broker forwarding.

## Complete HTTP and WebSocket streams

```sh
build/inspect/inspect tools/inspect/fixtures/objects.pcap --follow 1 --full --http
build/inspect/inspect tests/differential/closed-ws.pcap --follow 1 --full --http
```

The [HTTP cursor](../../../analysis/streams/README.md#complete-http-and-websocket-exchanges)
emits one request and its interim and final replies before the next
request. The first example includes an 8198-byte chunked response
starting in packet 10 and ending in packet 11. The second recognizes
a WebSocket upgrade, then reports one masked frame from A and two
frames from B. It checks framing without exposing the payloads. Use
`--objects` for the separate HTTP response object catalog.

## Export WebSocket messages

```sh
build/inspect/inspect tests/differential/closed-ws.pcap --follow 1 --websocket --messages
build/inspect/inspect tests/differential/closed-ws.pcap --follow 1 --websocket --message 1 >hello.bin
```

The first command lists the client text message in packet 7 and server
text message in packet 8. The second writes the five bytes of `Hello`,
without a newline. Treat the file as sensitive and untrusted. Binary
messages and empty messages are valid. Check the exit code before using
the result.

Each `websocket_message` row has a one-based `number`. The
[catalog](../../../analysis/streams/ws_messages.omg) lists A's messages
first, then B's, preserving TCP order within each sender. `opcode` is
1 for text or 2 for binary. `frames` counts data fragments and `length`
counts their unmasked payload bytes. Pings, pongs and closes have no
message numbers. `controls` counts control frames within the message's
wire span. That span includes headers and masks. It begins at the
sender-relative TCP byte `offset` and covers `wire_length` bytes.
`start_packet` and `end_packet` identify the first observed sources of
the span's first and last byte.

Both commands require a complete TCP pair through FIN, up to 1 MiB per
sender, with A as HTTP client. They rely on a visible HTTP/1.1 upgrade.
They do not authenticate peers, verify the WebSocket challenge, decode
encrypted traffic or apply extensions such as permessage-deflate.
The catalog allows 4096 messages and up to 256 fragments each.
A malformed or unfinished message, even after the selection, blocks
all output. Use [frame inspection](#complete-http-and-websocket-streams)
to investigate earlier evidence.

## Complete DNS streams

```sh
build/inspect/inspect tests/differential/tcp-dns.pcap --follow 1 --full --dns
```

For the same strictly validated transport profile as the TLS and HTTP/2
mode below, this emits one `tcp_dns` row per [framed DNS message](../../../analysis/streams/README.md#long-dns-transactions)
in prefix availability order. Each sender then gets an `application_end`
summary. The example pairs responses with queries 2 and 1, in that order.
Queries and replies can span packets or share one packet. The numeric
question type and class are included without printing question names.

## Longer TLS and HTTP/2 streams

```sh
build/inspect/inspect tools/inspect/fixtures/hello.pcap --follow 1 --full --tls
build/inspect/inspect tools/inspect/fixtures/http2.pcap --follow 1 --full --http2
```

Use `--full` for a capture with both SYNs, both FINs and complete
undisputed coverage after any repairs. The inspector validates both
directions before printing application rows. A reset, missing boundary,
gap or conflict returns 9 with no application rows. Resource refusal
returns 4. Each direction retains up to 1 MiB of TCP payload and up to
4096 segments that added bytes. Identical retransmissions need no
additional source slots. For partial or conflicting traffic, omit
`--full` to see the ordinary bounded follow evidence.

The [record cursor](../../../analysis/streams/README.md#complete-direction-record-cursor)
emits application rows and an `application_end` summary for A, then B.
These rows omit conversation and TCP span lists. `start_packet` and
`end_packet` identify the first observed sources of the first and last
byte. Reordering can reverse these packet numbers. The boundary is
`fin`. Check each summary's `status` and consumed length independently.
Transport completeness does not imply application validity. A parser
stop leaves earlier complete rows visible. The limit is 65,536 units
per direction. The inspector emits no raw payload or header strings.
