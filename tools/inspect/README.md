# Offline packet inspector

`inspect` reads a local PCAP or PCAPNG capture in file order. The default
view emits one JSON object per packet. You can also query stream events,
calculate statistics and export selected bytes.

## Try a capture

Build the Linux x86-64 command from the Network root. The included
[DNS capture](../../tests/replay/dns.pcap) contains a query and a response.

```sh
omega build --build-dir build/inspect tools/inspect/build.omg
build/inspect/inspect tests/replay/dns.pcap
build/inspect/inspect tests/replay/dns.pcap dns.answer.ttl --where udp.src_port=53
```

The second inspection selects packet 2 and reports an answer TTL of
300 seconds. Run `inspect --fields` to list projectable packet fields and
`inspect --filters` for the filter types and operators in this build.

## Choose a task

| I want to… | Start with | Guide |
| --- | --- | --- |
| Follow an IP datagram across a router | `--compare OTHER --routed [--clocks]` | [Routed links](guides/captures.md#compare-across-a-router) |
| Merge recordings using two clock readings | `segments merge --calibrate` | [Clock correction](../segments/#merge-recordings-from-different-clocks) |
| Compare captures after insertions or packet loss | `--compare OTHER --align` | [Alignment](guides/captures.md#compare-across-missing-packets) |
| Read annotations or drop counts, compare files, or write a subset | `--metadata`, `--names`, `--compare`, `--capture`, `--capture-names` | [Capture files](guides/captures.md) |
| Remove application data and annotations while retaining identifying headers | `--capture-headers` | [Keep fixed headers](guides/captures.md#keep-fixed-headers) |
| Replace IP addresses and remove link identifiers on selected packets | `--capture-masked` | [Mask addresses](guides/captures.md#mask-addresses) |
| Save a TCP segment and the frames it references | `--tcp --capture-exchanges` | [TCP links](guides/captures.md#save-direct-tcp-references) |
| Save a connection through the first TLS reply | `--joins --tls PORT --capture` | [TLS evidence](guides/joins.md#retain-the-first-tls-reply) |
| Save the DNS and handshake evidence for a TCP opening | `--joins --capture` | [Referenced packets](guides/joins.md#save-the-referenced-packets) |
| Save a UDP question, truncated reply and paired TCP retry | `--dns --fallback --capture-exchanges` | [DNS fallback packets](guides/dns.md#save-the-udp-and-tcp-exchange-together) |
| Save paired unicast UDP questions and replies | `--dns --capture-exchanges` | [DNS datagrams](guides/dns.md#dns-over-udp) |
| Save DNS questions and replies across split TCP segments | `--decode dns PORT --capture-exchanges` | [Matched DNS messages](guides/dns.md) |
| Save MQTT request and reply packets including QoS 2 stages | `--decode mqtt PORT --capture-exchanges` or `--decode mqtt5 PORT --capture-exchanges` | [MQTT exchanges](guides/captures.md#save-an-mqtt-exchange) |
| Query or save HTTP/1.1 and HTTP/2 messages together | `--decode web PORT[,PORT] [--capture-exchanges]` | [Mixed HTTP](guides/web.md) |
| Track more than 4,096 active service conversations | `--decode http PORT --decoders 8192` | [Busy services](guides/busy.md) |
| Decode applications on fragmented IPv4 and IPv6 | `--timeline dns:53,web:80 --reassemble --reorder` | [Fragmented application traffic](guides/packets.md#decode-applications-on-fragmented-ip) |
| Inspect HTTP/1, DNS or TLS after a missing handshake | `--decode http PORT --midstream` | [Visible TCP starts](guides/events.md#start-without-a-captured-handshake) |
| Wait for missing TCP bytes in an application scan | `--decode http PORT --reorder` | [Out-of-order TCP delivery](guides/reordering.md) |
| Filter and export replies from several services | `--timeline dns:53,web:80 --tsv dns.id,web.response.status --where 'dns.response_to or web.response'` | [Mixed events](guides/timeline.md#export-a-table-of-matching-events) |
| Include nearby events on the same clock | `--timeline dns:53,web:80 --around 0.100 --where web.request` | [Time windows](guides/timeline.md#include-nearby-events) |
| Trace several services in capture order | `--timeline dns:53,web:80,tls:443,quic:443` | [Service timeline](guides/timeline.md) |
| Save conversations with matching events | `--timeline dns:53,web:80 --capture-flows` | [Whole service flows](guides/timeline.md#save-flows-behind-matching-events) or [include nearby flows](guides/timeline.md#save-the-flows-behind-a-time-window) |
| Find TLS alerts and ambiguous DNS replies | `--decode NAME PORT --expert` | [Application diagnostics](guides/diagnostics.md) |
| Locate failed HTTP decoding or a cancelled exchange | `--decode web PORT[,PORT] --expert` | [Stream diagnostics](guides/web.md#locate-failed-messages) |
| Compare transfer times and sizes across both versions | `--decode web PORT[,PORT] --transfers` or `--latency` | [Completed transfers](guides/web.md#compare-completed-transfers) |
| Save the packets contributing to one HTTP/2 stream | `--decode http2 PORT --capture-exchanges` | [HTTP/2 exchange packets](guides/captures.md#save-an-http2-exchange) |
| Save an HTTP/1 request and its complete response | `--decode http PORT --capture-exchanges` | [HTTP exchange packets](guides/captures.md#save-an-http-exchange) |
| Save entire TCP or UDP flows matching a packet or application event | `--tcp --capture-flows` or `--decode NAME PORT --capture-flows` | [Whole flows](guides/captures.md#save-whole-flows-matching-an-event) |
| Save packets matching a TCP or application filter | `--tcp --capture` or `--decode NAME PORT --capture` | [Event subsets](guides/captures.md#save-packets-that-complete-matching-events) |
| Read packet trees in another program | `--tree --protobuf` | [Packet schema and checks](guides/protobuf.md#packet-trees) |
| Locate packet problems | `--expert`, [protobuf](guides/protobuf.md#packet-diagnostics) | [Packet diagnostics](guides/packets.md#packet-diagnostics) |
| Trace protocol spans or reconstruct fragments | `--tree`, `--reassemble` | [Packets](guides/packets.md) |
| Match addresses, bytes and field comparisons, or export columns | `--where`, `--tsv` | [Filters and fields](guides/filters.md) |
| Export captured bytes for a frame or transport payload | `--tsv frame.bytes`, `--tsv tcp.payload`, `--tsv udp.payload` | [Hexadecimal bytes](guides/filters.md#export-captured-bytes) |
| Count packets, endpoints or values | `--stats`, `--interval`, `--endpoints`, `--dns`, `--values` | [Statistics](guides/statistics.md) |
| Sum up to four numeric fields on one clock | `--interval SECONDS --sum FIELD,...` | [Traffic measures](guides/intervals.md) |
| Count selected events and completing packets over time | `--decode NAME PORT --interval SECONDS` or `--tcp --interval SECONDS` | [Event intervals](guides/intervals.md#event-intervals) |
| Measure HTTP/1.1, HTTP/2, TLS, MQTT or DNS response times | `--decode NAME PORT --latency` or `--dns --latency` | [Response latency](guides/statistics.md#response-latency) |
| Explain retransmissions, stalls and gaps across a conversation | `--tcp --expert [--protobuf]` | [TCP diagnostics](guides/tcp.md#diagnose-tcp-conversations) |
| Find slow ACKs, closed receive windows or sequence gaps | `--tcp [--latency]` or `--decode tcp PORT` | [TCP segments across conversations](guides/tcp.md#tcp-segments-across-conversations) |
| Read TCP segment evidence in another program | `--tcp --protobuf` | [TCP report](guides/protobuf.md#tcp-segments) |
| Export selected TCP and UDP conversations to another program | `--conversations --protobuf` | [Binary schema and reader contract](guides/protobuf.md) |
| Measure TCP opening times across connections | `--conversations --latency` | [Initial RTT](guides/tcp.md#initial-round-trip-time) |
| Link a TURN channel to its peer and bind exchange | `--turn PORT [--capture-exchanges]` | [TURN history](guides/turn.md) |
| Match NTP requests with replies and save a pair | `--ntp [--capture-exchanges]` | [Clock evidence](guides/ntp.md) |
| Follow a truncated UDP reply into a TCP DNS transaction | `--dns --fallback` | [DNS retries](guides/dns.md#follow-a-truncated-udp-answer) |
| Time the first HTTP/1.1 request and final response headers | `--joins --http PORT` | [HTTP, CONNECT and DNS media](guides/http-joins.md) |
| Time a DNS lookup, TCP opening and first TLS reply | `--joins --tls PORT` | [TLS service timing](guides/joins.md#follow-the-first-tls-response) |
| Trace a DNS reply to a possible TCP connection | `--joins` | [DNS and handshake timing](guides/joins.md) |
| Identify a conversation or examine loss and retransmission | `--conversations [--capacity N]`, `--follow FIRST` | [TCP and UDP conversations](guides/tcp.md) |
| Export a complete TCP direction from a file | `--follow FIRST --large --raw-a` or `--raw-b` | [Large transfers](guides/tcp.md#large-transfers) |
| Query events in a large or reordered TCP conversation | `--follow FIRST --large --decode NAME` | [Replay a complete flow](guides/events.md#replay-a-complete-flow) |
| Read messages in one TCP conversation | `--follow FIRST --full` with a protocol | [Application records](guides/applications.md) |
| Save DNS and the opening QUIC datagrams | `--joins --quic PORT --capture` | [First flight](guides/quic.md#save-the-first-flight) |
| Compare QUIC attempts with preceding DNS answers | `--joins --quic PORT` | [DNS and QUIC](guides/quic.md#compare-previous-dns-answers) |
| Match QUIC Initials, responses and Handshakes on a UDP service | `--decode quic PORT [--attempts]` | [QUIC attempts](guides/quic.md) |
| Query HTTP, TLS, DNS, MQTT or WebSocket across conversations | `--decode NAME PORT` | [Stream events](guides/events.md) |
| Read server-sent data in an open HTTP response | `--decode sse PORT --tsv sse.data` | [EventSource records](guides/events.md#query-server-sent-events) |
| Match a proxy reply to the TLS records in its tunnel | `--decode proxy PORT` | [CONNECT and TLS](guides/events.md#query-connect-and-tls) |
| List or export a visible TLS 1.2 server certificate with parsed X.509 fields | `--follow FIRST --tls --certificates` | [TLS server certificates](guides/applications.md#export-visible-server-certificates) |
| Compute JA3/JA3S/JA4/JA4S fingerprints and dissect visible X.509 chains on any port | `--fingerprints` | [X.509 and JA3/JA4](../../protocols/tls/README.md#full-x509-asn1-der-certificate-dissection) |
| Dissect L2-L3 tunnels, VPN, control-plane, and wireless framing | `--tunnels` | [Tunneling and infra wire codecs](../../protocols/tunnel/README.md) |
| Dissect L7 RPC, database, remote-access, mail, proxy, media, and DTLS framing (with multi-packet & out-of-order TCP stream reassembly for gRPC/HTTP/2, PostgreSQL, MySQL, SMB2/3, and SSH-2) | `--services` | [Application wire codecs](../../protocols/app_wire/README.md) |
| Find a Git v2 fetch and measure pack line sizes | `--decode git PORT` | [Native Git](guides/git.md) |
| Inspect pipelined Redis commands and replies | `--decode resp PORT` | [RESP2 structure](guides/resp.md) |
| Trace MQTT 5 topic aliases and properties | `--decode mqtt5 PORT` | [MQTT 5](guides/events.md#query-mqtt-5) |
| Save an MQTT payload or its topic | `--follow FIRST (--mqtt or --mqtt5) --messages` | [MQTT publications](guides/applications.md#export-mqtt-publications) |
| Trace WebSockets across HTTP/2 tunnels | `--decode websocket2 PORT` | [Extended CONNECT](guides/websocket2.md) |
| Extract a complete WebSocket message | `--follow FIRST --websocket --messages` | [WebSocket messages](guides/applications.md#export-websocket-messages) |
| Export a response chosen by a filter | `--decode web PORT[,PORT] --object --where EXPR` | [Transfer filter](guides/objects.md#export-by-transfer-filter) |
| List or export HTTP/1 and HTTP/2 responses | `--follow FIRST --objects` | [HTTP objects](guides/objects.md) |

Check the [exit code](#exit-codes) and any summary before relying on a
result. Missing bytes, unsupported protocols and storage limits can
leave partial evidence. **Treat capture data and exported bytes as
sensitive.** Some export modes write binary data to standard output.

## Examples

### Metadata and span columns

Combine a capture number with a field value and its frame-relative
offset. [Column selection](guides/filters.md#metadata-and-span-columns)
also supports repeated values, timing and flow identity.

```sh
build/inspect/inspect tests/replay/dns.pcap --tsv dns.id,dns.id@offset,frame.length
```

### Comparing two captures

Use `inspect FIRST.pcap --compare SECOND.pcapng` for
[packet and layer differences](guides/captures.md#comparing-two-captures).

### HTTP response objects

Find a conversation's first packet with `--conversations`. Use that
number to [list objects](guides/objects.md#http-response-objects).

```sh
build/inspect/inspect tools/inspect/fixtures/objects.pcap --follow 1 --objects
```

### Decode a stored representation

The [optional decoder](guides/objects.md#decode-a-stored-representation)
handles gzip, zlib and Brotli. Use `--large --decoded N --max-bytes B`
for a bounded export from a seekable HTTP/1.1 capture. Add `--http2`
between `--large` and `--decoded` for HTTP/2. The default build exports
the stored representation. To select by a shared HTTP/1.1 or HTTP/2
predicate, use [`--decode web PORT[,PORT] --decoded --max-bytes B --where EXPR`](guides/objects.md#export-by-transfer-filter).

## Exit codes

| Exit | Meaning |
| --- | --- |
| 0 | All capture records processed. Inspect individual packet statuses. |
| 2 | Invalid arguments, path over 4096 bytes, field list over 512 bytes, name over 128 bytes or expression over 1024 bytes |
| 3 | File open, read or close failed |
| 4 | Record or block exceeds the 1 MiB window, offset overflow or another resource limit |
| 5 | Malformed, incomplete or unsupported capture |
| 6 | Export failed, including an output line over 16384 bytes |
| 8 | No observed TCP conversation starts at the given packet number |
| 9 | Requested IP reassembly, TCP data, application evidence or QUIC first flight is incomplete or disputed |
| 10 | Unsupported, malformed or incomplete HTTP exchange or object stream |
| 11 | Requested object absent or no complete response matched the filter |
| 15 | Compressed output requested from the build without a decoder |
| 16 | Unsupported or conflicting content coding |
| 17 | Invalid or incomplete compressed representation |
| 18 | Capture changed between reads during flow, exchange or object export |
| 19 | Selected DNS or TURN exchange is incomplete, invalid or ambiguous |
| 20 | Incomplete, invalid or unsupported application message stream |
| 21 | Message number outside the application catalog |
| 22 | Selected MQTT control has no trusted complete exchange |
| 23 | More than one complete response matched the object filter |

Diagnostics go to standard error. A late error can leave earlier complete lines on standard output. Check the process exit code before treating a result as complete.

## Follow the code

Start at [dispatch](main.omg) with the first flag. For example, trace
`--decode dns 53 --tsv dns.id` through [selection and filters](command/selection_options.omg)
to [report selection](report.omg). A zero port stops at the argument
check before opening the capture. A valid port reaches [stream events](views/events.omg).
The [follow command](command/follow.omg) handles a single TCP conversation.
[Packet scans](packets.omg) own the read loop and per-record decisions.

The [view map](views/README.md) links each mode to its output and tests. [Input](input.omg) reads records, the
[packet inspector](../../analysis/packet/) interprets fields and
[output.omg](output.omg) writes shared JSON Lines and TSV rows.
[Fixtures](fixtures/) pair synthetic inputs with expected exports.

The host adapter uses the read-only path of `Filesystem::open`. Omega's
combined open signature also declares write and mutation authorities.
The conversation listing and packet flow index use OS pages. [Size the index](guides/filters.md#size-the-flow-index)
with `--flows`. The value counter can also request OS pages for an explicit `--capacity`. Capture and analysis packages have no file or network access.

## Decrypt a TLS, DTLS, or QUIC session

Opt-in TLS 1.2/1.3 (`--follow FIRST --tls (--keylog FILE | --dsb) [--raw-a | --raw-b | --http | --http2 | --dns | --grpc | [--http | --http2] --doh | --websocket [--messages | --message N] | (--mqtt | --mqtt5) [--messages | --message N | --topic N] | [--http | --http2] (--objects | --object N | --decoded N)]`),
DTLS 1.2/1.3 (`--decode dtls PORT --decrypt (--keylog FILE | --dsb) [--raw-a | --raw-b]`),
QUIC v1/v2 (`--decode quic PORT --decrypt [--keylog FILE | --dsb] [--http3 [--doh] | --doq]`),
and HTTP/3 (`--decode http3 PORT --decrypt [--keylog FILE | --dsb] [--doh | --objects | --object N | --decoded N]`)
decryption lives behind the isolated [decryption boundary](decryption.omg).
The default `inspect` build selects `Unavailable` with zero OpenSSL bindings
and refuses decryption requests with exit code 15. The optional
`inspect_decoded` build binds `libcrypto.so.3` ([crypto.omg](crypto.omg)) and
never reads environment variables implicitly: keys come only from an explicit
`--keylog` file or PCAPNG Decryption Secrets Blocks (`0x544c534b`) under
`--dsb`. TLS 1.3 decryption supports multi-connection PSK session-ticket
resumption (`ServerHello` `pre_shared_key` ext 41) and RFC 8446 §4.2.10 0-RTT
early data (`CLIENT_EARLY_TRAFFIC_SECRET`, emitting `"epoch":"early"`,
`"resumed"`, `"early_data"`, and `"early_bytes"`). DTLS decryption
([dtls_decrypt.omg](views/decrypt/dtls_decrypt.omg)) covers RFC 6347 DTLS 1.2
AEAD records (explicit-IV AES-GCM and ChaCha20-Poly1305), RFC 9146 DTLS 1.2
Connection IDs (`tls12_cid(25)` records with `connection_id(54)` negotiation,
§5.3 AAD, and `DTLSInnerPlaintext` unpadding), and RFC 9147 DTLS 1.3
unified-header records (RFC 9147 §5.9 `"dtls13"` HKDF label prefix, §4.2.3
sequence-number decryption via `sn` keys, `C=1` Connection IDs negotiated via
`ClientHello` and decrypted Epoch 2 `EncryptedExtensions` ext 54, 8/16-bit
sequence reconstruction, Epochs 1–3 and post-KeyUpdate Epoch 4+ ratcheting
committed only after AEAD authentication, CID-based association tracking across
NAT IP/port migration emitting `"cid"` and `"cid_records"`, and coalesced
multi-record UDP datagrams). QUIC Initial packets
decrypt directly from the Client Initial DCID without a keylog, Retry packets
verify the RFC 9001 §5.8 / RFC 9369 §3.3.3 Retry Integrity Tag and rotate
Initial keys to the Retry SCID, 0-RTT early-data packets decrypt via
`CLIENT_EARLY_TRAFFIC_SECRET` across AES-128-GCM, AES-256-GCM, and
ChaCha20-Poly1305 even when coalesced before `ServerHello`, and Handshake/1-RTT
packets support unbounded RFC 9001 §6 multi-generation Key Phase ratcheting
(`0 -> 1 -> 0 -> 1 ...`, retaining previous-generation keys for reordered
packets per §6.5 and never advancing the ratchet on failed AEAD authentication,
emitting `key_generation` and `key_updates`). With `--http3` (or `--decode http3`),
decrypted 1-RTT QUIC STREAM frames feed the pure [HTTP/3 connection observer](../../analysis/quic/http3.omg)
with full RFC 9204 [Dynamic QPACK](../../protocols/http3/qpack_dynamic.omg)
(emitting `http3_settings`, `http3_qpack_encoder`, `http3_blocked`,
automatically unblocked `http3_headers`, `http3_data`, and `http3_goaway` JSONL
records, cataloging/exporting response bodies via `--objects`, `--object N`,
and `--decoded N` as described in [HTTP/3 response objects](guides/objects.md#http3-response-objects),
or dissecting RFC 8484 DNS over HTTP/3 via `--doh`). Decrypted application views
([tls_apps.omg](views/decrypt/tls_apps.omg) and [quic_decrypt.omg](views/decrypt/quic_decrypt.omg))
dissect DoT (`--dns`), MQTT-TLS (`--mqtt` / `--mqtt5` with `--messages`/`--message N`/`--topic N`),
WSS (`--websocket` with `--messages`/`--message N`), gRPC/Protobuf over HTTP/2 (`--grpc`),
DoH over HTTP/1.1, HTTP/2, and HTTP/3 (`--doh`, supporting `POST` and `GET ?dns=<base64url>`),
and RFC 9250 DoQ (`--doq`), failing closed with exit 20 on malformed inner framing.
On seekable captures, TLS flows exceeding 1 MiB escalate automatically to
streaming range-indexed decryption ([tls_large.omg](views/decrypt/tls_large.omg))
and HTTP/3 responses exceeding 256 KiB or 64 chunks stream via a verified second
pass ([quic_decrypt.omg](views/decrypt/quic_decrypt.omg)), supporting multi-megabyte
raw exports in O(1) memory and compressed `--decoded N` expansion up to 128 MiB
coded / 512 MiB decoded under a 3 MiB stack.
No unauthenticated plaintext is released on AEAD verification failure (exit 19).

From the repository root run `make check-tools/inspect inspect` for
native and Psi checks and command examples. Use the
[offline comparisons](../../tests/differential/) to compare with TShark.

## Headless indexed session

Use `inspect FILE --session [--attach FILE2 ...] [--clock-offset N:OFFSET_NS | --clock-drift N:OFFSET_NS:DRIFT_PPB:ANCHOR_NS | --clock-sync N:REF_T0:CAP_T0:REF_T1:CAP_T1]... [--capacity N] [--index-file PATH] [--protobuf] [--protobuf-in]` to
index a seekable PCAP or PCAPNG capture — or a chronologically merged federation
of up to 8 seekable PCAP/PCAPNG captures (`--attach`, up to 7 additional files) —
once into a bounded OS-paged `PacketEntry` table (default 65,536 packets,
configurable up to 4,194,304 via `--capacity`) and serve line-oriented text
commands or length-delimited binary Protobuf requests (`--protobuf-in`,
[session.proto](session.proto), `cathedral.network.session.v1.RequestStream`)
with JSONL or immediate length-delimited Protobuf (`--protobuf`,
`cathedral.network.session.v1.Session`) responses over standard input/output
without re-scanning on every request. Federated sessions stream a K-way
chronological merge across mixed PCAP/PCAPNG timestamp resolutions
([order.omg](../../analysis/capture/pcapng/order.omg)) with optional per-capture
constant offset (`--clock-offset N:OFFSET_NS`), affine clock-drift slope
calibration (`--clock-drift N:OFFSET_NS:DRIFT_PPB:ANCHOR_NS`, `|DRIFT_PPB| <= 10^8`),
or automatic two-anchor slope estimation (`--clock-sync N:REF_T0:CAP_T0:REF_T1:CAP_T1`,
`1 <= N <= capture_count`, aligning captures from unsynchronized multi-hour hosts
before merging and storing calibrated timestamps), stitch conversations split across
rotated captures into unified flows, tag each entry with its capture index
(`0..7`), route random-access reads directly to the owning file handle, and
emit capture provenance (`captures`, `capture`, `clock_offset_ns`, `clock_drift_ppb`,
and `clock_anchor_ns`) on federated responses while leaving single-capture
zero-calibration output unchanged.
When `--index-file PATH` is passed, `inspect` persists and reuses verified
on-disk indexes across restarts — `OMGIDX01` on single uncalibrated captures and
`OMGIDX02` on multi-file federated or clock-calibrated captures
([packet_index_wire.omg](../../analysis/conversations/packet_index_wire.omg),
[index_store.omg](views/session/index_store.omg)) — with per-capture SHA-256
fingerprinting (size + head/tail 4 KiB), stored `clock_offset_ns`/`clock_drift_ppb`/
`clock_anchor_ns` validation, and a 128-bit streaming file checksum, reporting
`index_source` (`"built"`, `"loaded"`, or `"rebuilt"`) in `session_ready` / `Meta`
and refusing corrupted or non-index files with exit code 5 without overwriting them.
Supported commands ([session_commands.omg](views/session/session_commands.omg),
[session.omg](views/session/session.omg)) include `summary`, `captures`,
`calibrate [--packets] [--jump-threshold NS] REF0 CAP0 REF1 CAP1 [...]` (exact
integer Ordinary Least Squares slope estimation and piecewise NTP forward/backward
step-jump discontinuity detection over 2..16 timestamp or O(1) indexed packet pairs),
`packet N`, `tree N`, `bytes N [OFFSET [LENGTH]]`,
`query [--limit L] [--offset O] [--capture C] EXPR`,
`timeline START END [--limit L] [--offset O] [--capture C]`,
`conversations [--limit L] [--offset O]`, `flow FIRST [--limit L] [--offset O]`,
`follow FIRST`, and `quit`/`exit`. Non-seekable inputs are refused with exit
code 3; malformed or overlong (>4,096-byte) commands return a `session_error` /
`Error` response.

## Heuristic protocol classification

Use `inspect FILE --decode auto [--port-fallback]` ([auto_decode.omg](views/dissect/auto_decode.omg))
for opt-in content-based protocol identification on arbitrary ports
(TLS+ALPN, HTTP/1.1+Upgrade, HTTP/2, QUIC v1/v2, SSH, PostgreSQL, Redis,
MQTT, WireGuard, STUN, and DNS). Each `heuristic_detection` JSONL record
reports explicit dispatch provenance (`heuristic`, `negotiated`, or
`port` when `--port-fallback` is enabled) and any negotiated inner
protocol (`http2`, `websocket`, etc.).

## Continuous live streaming

Use `inspect FILE --stream [--where EXPR] [--flush-every N] [--port-fallback] [--protobuf]`
([stream.omg](views/session/stream.omg)) to consume a PCAP or PCAPNG stream sequentially
from `/dev/stdin`, a FIFO, a live `capture` pipeline, or a file without seeking.
It runs in constant OS-paged memory and writes unbuffered real-time JSONL or
immediate length-delimited Protobuf ([stream.proto](stream.proto),
`cathedral.network.stream.v1.Stream`) events as packets arrive: `flow_open` on
first observation of a conversation, `heuristic_detection` on content or
ALPN/Upgrade classification, `diagnostic` on packet errors or bounded
flow-table saturation (`flow_table_full`, continuing without dropping packets),
`packet` for every frame matching `--where`, and `summary` at optional
`--flush-every N` checkpoints and EOF.



