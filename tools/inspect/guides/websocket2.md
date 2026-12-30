# WebSockets over HTTP/2

[Inspector](../README.md) · [Application events](events.md) · [Replay the peer](../../../tests/differential/websocket2/README.md)

Use `--decode websocket2 PORT` for RFC 8441 on an in-order cleartext
HTTP/2 connection. Use [`--decode websocket PORT`](events.md#query-websocket-frames-across-conversations)
for the HTTP/1.1 Upgrade handshake. Encrypted packet data is opaque.

## Try a multiplexed session

```sh
make inspect
gzip -dc tests/differential/websocket2/peer.pcap.gz >build/tunnels.pcap
build/inspect/inspect build/tunnels.pcap --decode websocket2 38086
build/inspect/inspect build/tunnels.pcap --decode websocket2 38086 \
    --tsv tcp.stream,http2.streamid,websocket.client,websocket.opcode,websocket.message.length \
    --where 'websocket.message.complete=true'
build/inspect/inspect build/tunnels.pcap --decode websocket2 38086 \
    --where 'websocket2.kind=4 && http2.headers.status=403'
```

Packet 8 contains three extended CONNECT offers and a regular GET.
Stream IDs 1 and 3 open independent WebSocket tunnels. Stream 7 is
refused in packet 10. A mask from stream 1 straddles DATA frames. A
ping interrupts a fragmented text message whose final continuation
completes a split UTF-8 character. Across both directions the peer
exchanges eleven frames, four complete messages and six controls.
The packet stream includes a normal HTTP response, which never enters
either WebSocket receiver.

## Identify the stream and the event

Use the pair `tcp.stream` and `http2.streamid`. The inspector retains
`http2.type` and `http2.length` for the enclosing HTTP/2 frame. A
response header can supply `http2.headers.status`. The server must
advertise SETTINGS_ENABLE_CONNECT_PROTOCOL before the request begins.
`websocket2.enabled_in` names the first enabling packet.
`websocket.request_in` and `websocket.response_in` name the first
packet of each opening HEADERS frame even when a CONTINUATION
completes it later.

| `websocket2.kind` | JSON kind | Meaning |
| --- | --- | --- |
| 2 | `websocket2_offer` | Admitted extended CONNECT |
| 3 | `websocket2_open` | Successful reply |
| 4 | `websocket2_rejected` | Unsuccessful final HTTP status |
| 5 | `websocket2_frame` | A complete, validated WebSocket frame |
| 6 | `websocket2_closed` | Both senders closed and ended the stream |
| 7 | `websocket2_reset` | RST_STREAM with `websocket2.reset_code` |
| 8 | `websocket2_partial` | END_STREAM before a clean WebSocket close |
| 9 | `websocket2_not_enabled` | Missing or late permission |
| 10 | `websocket2_unsupported` | Unsupported selection or framing |
| 11 | `websocket2_invalid` | Invalid handshake, order or frame |
| 12 | `websocket2_limit` | Tunnel pool or receiver limit |
| 13 | `websocket2_interrupted` | Compression or connection setting failure |

`websocket.client` identifies the sender. A frame row uses the same
`websocket.*` fields as the Upgrade profile. Offsets count unpadded
tunnel octets per sender, starting at zero. Start references identify
the first packet of the containing DATA frame. The event packet is
where the containing HTTP/2 frame completes. Control frames leave an
in-progress message intact. The summary counts data frames' payload
bytes only. No body strings, URL paths or subprotocol names are emitted.

## Boundaries

The inspector tracks up to 4096 conversations and 32 concurrent HTTP/2
senders with 16 KiB frames. Up to 128 outstanding offers or open
tunnels share a pool. A lost TCP prefix or HPACK failure can interrupt
all active tunnels of that connection. An invalid mask or a reset
retires only the affected stream. A server GOAWAY prevents fresh
offers. The scan does not reconstruct flow-control windows, decrypt
TLS or accept negotiated compression and subprotocols. A capture
ending with open tunnels reports `active_tunnels`. A resource limit
can return exit 4 after partial results.

`--where`, `--tsv` and `--values` work on these rows.
`--capture` saves matching completion packets, which can also carry
unrelated streams. Use `--capture-flows` to retain the entire connection
for replay. Raw captures can contain sensitive data. Message body
export and a single-flow `--large` replay are unavailable for this profile.
