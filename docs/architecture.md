# Follow a request or a packet

Start at the event you can observe. The [package map](../README.md#package-map)
groups the same code by owner. The [original plan](original-plan.md)
records the design discussion before implementation.

| Event | First decision | Follow through to a check |
| --- | --- | --- |
| An app asks for a DNS answer | [Start a transaction](../clients/dns/client.omg) | [Construct a question](../protocols/dns/wire.omg), [receive from a peer](../integrations/omega/datagram.omg), [exercise the exchange](../examples/loopback/lookup.omg) |
| A browser opens a page | [Bind an origin and credentials](../hosted/navigation/browser.omg) | [Order the requests](../hosted/navigation/ordered.omg), [check the response](../hosted/navigation/validation.omg), [verify reuse](../tests/pool/main.omg) |
| A response determines the next page | [Check the pool grant](../hosted/navigation/#request-more-pages-after-a-response) | [Admit each submission](../hosted/http/rounds.omg), [check cookies and reject a mixed group](../tests/pool/main.omg) |
| A page needs stylesheets | [Admit the group](../hosted/navigation/group.omg) | [Start the provider](../hosted/navigation/provider_group.omg), [check independent outcomes](../tests/resources/main.omg) |
| A client selects HTTP/3 | [Bind the peer and profile](../hosted/http3_browser/session.omg) | [QUIC provider](../hosted/http3/), [independent server](../tests/http3_browser/) |
| A peer offers a WebSocket extension | [Choose a pinned session](../hosted/wss/session.omg) | [Check the negotiated parameters](../hosted/wss/headers.omg), [reject partial offers before OPEN](../tests/wss_browser/main.omg) |
| A peer stops responding after nomination | [Check consent](../clients/ice_lite/consent.omg) | [Expire the pair](../clients/ice_lite/pair.omg), [compare an independent peer](../tests/ice/) |
| An app opens a socket on a shared link | [Check ownership](../stack/sockets/service.omg) | [Poll or deliver a frame](../stack/sockets/driver.omg), [compare with Linux](../tests/tcp_linux/sockets.md) |
| A Cathedral app sends a request | [Guest program](../examples/cathedral/) | [Broker](../examples/cathedral/service/broker.omg), [frame adapter](../integrations/cathedral/adapter.omg), [recorded exchange](../tests/cathedral_http/) |
| A guest receives two responses | [Wait for the next page](../examples/cathedral/service/responses.omg) | [Schedule both sockets](../examples/cathedral/service/pair.omg), [check completion under loss](../examples/concurrent/peer.mk) |
| A guest needs a named service | [Resolve in the application](../examples/resources/lookup.omg) | [Check the channel transcript](../integrations/cathedral/streams/exchange.omg), [issue the next grant](../examples/resources/service/dispatch.omg), [trace the TCP retry](../examples/resources/dns/dispatch/) |
| A guest wants one UDP message | [Open a connected datagram socket](../integrations/cathedral/streams/datagram.omg) | [Check sizes and retry a short buffer](../examples/streams/datagram_client.omg), [compare the Linux packets](../examples/streams/datagrams/) |
| A guest needs an incoming TCP stream | [Attach a worker](../integrations/cathedral/streams/#serve-incoming-connections) | [Transfer ownership](../stack/sockets/#hand-an-accepted-connection-to-another-account), [trace a reset between requests](../examples/streams/incoming/) |
| A guest wants to wait for bytes | [Start a deferred read](../integrations/cathedral/streams/client.omg) | [Recheck ownership and deadline](../integrations/cathedral/streams/provider.omg), [compare both readers](../examples/resources/reading.md) |
| A guest reader stalls | [Check its page credit](../examples/sharing/control/credit.omg) | [Advance both owners](../examples/sharing/provider.omg), [verify zero window and sibling progress](../examples/sharing/peer.mk) |
| A Cathedral guest follows a redirect | [Check the URL and cookie scope](../examples/chromatic/navigation/session.omg) | [Resolve both links](../examples/chromatic/navigation/document.omg), [validate the stylesheet](../examples/chromatic/navigation/reload.omg), [compare nginx and TShark evidence](../examples/chromatic/peer.mk) |
| A consumer persists a result | [Select the stable case number](../tests/schema/) | [Encode the declared shape](../tests/schema/tests.omg), [compare with protoc](../tests/schema/Makefile) |
| A capture consumer wants a schema | [Select a packet or conversation](../tools/inspect/guides/protobuf.md) | [Inspect a packet](../tests/schema/packets.mk), [compare declared IDs](../tests/schema/flows.omg) |
| An MQTT acknowledgment arrives | [Find the outstanding control](../analysis/streams/mqtt_exchanges.omg) | [Emit the event](../tools/inspect/views/events/mqtt.omg), [compare control pairs](../tests/differential/mqtt-pairs.mk) |
| A recording arrives in pieces | [Refill a bounded window](../tools/inspect/input.omg) | [Read a record](../analysis/capture/), [interpret its frame](../analysis/packet/inspect.omg), [compare with TShark](../tests/differential/) |
| A user requests live capture | [Check arguments](../tools/capture/policy.omg) | [Check BPF policy](../tools/capture/bpf_policy.omg), [open libpcap](../tools/capture/linux.omg), [stream into inspect](../tools/inspect/views/session/stream.omg), [test inside a disconnected guest](../tests/guest/) |
| An app makes a libsoup-free HTTPS call | [Select unified client](../hosted/unified/client.omg) | [Open TLS flow](../hosted/tls_flow/channel.omg), [frame HTTP/1.1 or HTTP/2](../clients/http/streaming.omg), [verify live nginx and zero libsoup linkage](../tests/native_https/) |
| A service runs pure-Omega TLS 1.3 | [Drive client or server handshake](../clients/tls13/handshake.omg) | [Protect records](../clients/tls13/record.omg), [verify X.509 SAN](../protocols/tls/x509.omg), [test static ELF against OpenSSL 3](../tests/native_tls13/) |
| A pure endpoint drives QUIC transport | [Process frames and loss recovery](../stack/quic/transport.omg) | [Parse wire frames](../protocols/quic/frames.omg), [enforce 3× anti-amplification and stream flow control](../stack/quic/transport_tests.omg) |
| A server absorbs a TCP SYN flood | [Issue stateless SipHash SYN cookie](../stack/sockets/syn_cookie.omg) | [Admit verified ACK into caller-sized pool](../stack/sockets/scalable.omg), [benchmark High-BDP CUBIC/SACK](../tests/benchmarks/stack/) |
| A caller opens a multi-GiB capture for random access | [Build O(1) packet index](../analysis/conversations/packet_index.omg) | [Serve stdio JSONL commands](../tools/inspect/views/session/session.omg), [verify against TShark](../tests/differential/session.mk) |
| A caller supplies TLS/QUIC keys for offline analysis | [Check decryption provider boundary](../tools/inspect/decryption.omg) | [Decrypt TLS](../tools/inspect/views/decrypt/tls_decrypt.omg) or [QUIC/HTTP/3](../tools/inspect/views/decrypt/quic_decrypt.omg), [compare against TShark](../tests/differential/tls-decrypt.mk) |

## Where decisions belong

A codec can report a valid DNS response from an unexpected peer. The
[client](../clients/dns/client.omg) checks whether it belongs to the
outstanding question. The [observer](../analysis/packet/decode/applications.omg)
can still report its fields. Neither consumer calls the other. Put shared
byte interpretation and its malformed examples with the codec.

The UDP socket gives the client a payload. A recorded Ethernet frame
includes link and transport headers and may stop before the end of the
datagram. [Link selection](../analysis/packet/link.omg) and
[IP decoding](../analysis/packet/decode/internet.omg) establish the offsets.
Preserve the captured prefix and the original length. Keep checksum
verification, offload uncertainty and delivery policy separate.

## Trace a refusal across a boundary

For an HTTPS request follow the [browser](../hosted/navigation/browser.omg)
through [policy](../hosted/navigation/policy.omg) before following the
[provider](../hosted/navigation/provider.omg). A URL supplies a destination.
The caller supplies authority. Check response metadata before changing
[cookies](../hosted/navigation/cookies.omg) or
[transport policy](../hosted/navigation/transport.omg). At the native
boundary compare the [bindings](../hosted/http/build.omg) with the
[request path](../hosted/http/fetch.omg). Follow cancellation to callback
completion and cleanup. [Local peers](verification.md) exercise failure
paths that a pure parser test cannot reach.

For a guest request, the [staging recipe](../examples/cathedral/Makefile)
shows which sources cross into Cathedral. The
[service](https://github.com/CathedralOS/Cathedral/tree/65172782ec4fe021eda8d824b36bb743a72b5d00/source/platform/services/network)
owns grants and channel budgets. Compare allowed and refused recordings.
A DNS answer can arrive in both while only the allowed address sees HTTP.
When a matched UDP answer has TC set, the [resource provider](../examples/resources/service/provider.omg)
can allow [one TCP retry](../examples/cathedral/service/dns_stream.omg)
at the same DNS peer. Follow the [paired captures](../examples/resources/dns/)
to distinguish a complete TCP answer from permission to use its address.
For later HTTP sessions the [answer lifetime profile](../examples/resources/dns/renewal.md)
shows when a new question can use a [retained address](../examples/cathedral/service/resolution.omg)
and when a changed grant requires a new lookup.

For an outgoing request body, follow [the guest uploader](../examples/resources/upload.omg)
through [write readiness](../integrations/cathedral/http/client.omg)
and the [binary transfer captures](../examples/resources/upload/).
The application observes queued bytes. The Linux peer can separately
confirm how many reached storage.

The [optional browser entry](../examples/chromatic/build.omg) selects
[LinkedPage](../examples/chromatic/main.omg) for the device-free supervisor.
The provider admits the exact request sequence. Compare the valid and
mismatched cache runs. Both receive HTTP 304, but the changed ETag
stops the page before the SVG request.

## Moving a local checkout

Omega imports and workspace selection by package name are unchanged.
For sibling builds using a literal source directory, update these prefixes
together with the dependency pin. The same paths apply to Make targets.

| Former location | Current owner |
| --- | --- |
| `adapters/omega` | [integrations/omega](../integrations/omega/) |
| `capture` | [analysis/capture](../analysis/capture/) |
| `endpoints` | [stack/endpoints](../stack/endpoints/) |
| `simulation` | [stack/simulation](../stack/simulation/) |
| `benchmarks` | [tests/benchmarks](../tests/benchmarks/) |

The benchmark commands now publish under `build/benchmarks/packet` and
`build/benchmarks/capture`. Omega records each build directory's original
source. A checkout can keep its old `build/bench` and `build/generator`
outputs while rebuilding from the new locations.
