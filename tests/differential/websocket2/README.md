# Independent WebSocket over HTTP/2 peer

Run `make inspect` and `make -f tests/differential/websocket2/Makefile`
from the Network root. The regular check needs TShark, text2pcap,
gzip, awk and jq. It replays a [recording](peer.pcap.gz) and
[generated cases](cases.awk) under a 4 MiB stack limit.

[The peer](peer.cjs) uses Node.js 24.22.3 with nghttp2 1.70.0 for
HTTP/2 and ws 8.23.4 for both WebSocket endpoints. The recorded
client and server used only 127.0.0.1:38086 in an isolated Linux
network namespace. The recording has 25 packets with zero reported
drops. No host traffic or user data is involved.

[The comparison](Makefile) asks TShark for the offers, response codes
and unpadded DATA bytes. It [groups the DATA](data.awk) by stream and
direction, creates four separate synthetic TCP payloads and uses
TShark's WebSocket dissector to check every opcode, size, mask and FIN.
This two-stage check also works with versions that do not dispatch
RFC 8441 DATA to the WebSocket dissector. The peer independently verifies
echoes, pong contents and close codes.

## Record a new private session

Only the optional live target needs Node.js, ws, user network namespaces,
iproute2 and the [capture tool](../../../tools/capture/README.md).
Provide ws through Node's module search path. The following installs
the pinned peer dependency locally and records in a fresh build directory.

```sh
npm install --ignore-scripts --no-audit --no-fund --prefix build/ws-peer ws@8.23.4
NODE_PATH="$PWD/build/ws-peer/node_modules" make -f tests/differential/websocket2/Makefile live
```

The default test never installs dependencies or contacts a network.
The live recipe starts both endpoints on the private loopback,
checks the capture counters and repeats the offline comparison.
See [the inspector](../../../tools/inspect/guides/websocket2.md).
