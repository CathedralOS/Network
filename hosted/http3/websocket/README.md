# WebSockets over HTTP/3

Use [client.run](client.omg) on Linux x86-64 for one RFC 9220 socket.
The [calling application](../../../tests/http3/websocket/main.omg) opens
a fresh QUIC v1 connection, negotiates extended CONNECT, exchanges text
and binary messages and closes the tunnel. For ordinary HTTP/3 requests,
see [fetch](../README.md).

## Before connecting

Supply application state, initiating HTTPS origin, exact WSS grant, requested
WSS URL, numeric source and peer address bytes, absolute CA file path and
a total timeout of 1 to 300,000 milliseconds. Issue the grant independently
of the requested address. The URL must include the path and match the
canonical DNS authority, HTTPS origin and query. Use one address family
and an explicitly granted peer. No resolver, cross-origin contact, cookies,
fallback, retry or redirect following. Protect the trust file. The provider
adds it to the default roots. See [provider setup](../README.md#independent-test).

After TLS authentication [opening](opening.omg) waits for the server
SETTINGS. A missing or zero ENABLE_CONNECT_PROTOCOL value refuses the
tunnel before any request. A complete SETTINGS frame must arrive within
the deadline. The peer still learns the TLS name. Only stream 0 carries
a request. Require a successful 2xx response without a content length,
content coding or unsolicited Sec-WebSocket fields. No compression.

`interactive_with` and `authorized_with` add a final protocol slice to
the interactive and authorized entries. An empty slice requests none.
Otherwise supply one exact HTTP token up to 128 bytes. Require one
matching field on the successful response before processing cookies or
calling the application. A server selecting a different protocol,
sending two selections or omitting the requested token fails the opening.

## Browser credentials

Use the [browser adapter](../../http3_browser/#open-a-websocket) for
a credentialed profile. Only trusted adapters should call
`client.authorized` with preselected cookie bytes. It validates the
cookie before binding and calls `Upgrade.accept` once with the validated
opening fields. A refusal ends the session before application delivery.
The ordinary and interactive entries use an empty cookie and ignore
response metadata.

## Application turns

Implement [Application.react](application.omg) with no I/O authority.
The separate interactive entry admits a trusted nonblocking bridge to
an existing local channel. Keep callbacks short. The host cannot
interrupt a callback. Each call borrows a message and 4 KiB reply space.

| Notice ID | Callback |
| --- | --- |
| 1 Opened | The peer accepted CONNECT. Send a command or wait. |
| 2 Text | Read one complete UTF-8 message. |
| 3 Binary | Read one complete binary message. |
| 4 Closed | Inspect code (field 1). Wait echoes a remote Close if needed. Cancel aborts. |
| 5 Poll | The host can accept a command. Idle waits are bounded at 10 ms. |

Commands are Cancel 1, Wait 2, Text 3, Binary 4 and Close 5. Text and
Binary carry the reply length in field 1. Close requests code 1000.
Always initialize the entire selected reply. [Input](input.omg) handles
fragmentation and pings. [Output](output.omg) validates client frames,
masks each with fresh OS randomness and retains the same bytes through
partial stream credit. The driver bounds each frame and assembled message
to 4,096 payload bytes, outgoing frames including controls to 4,096 and
delivered messages to 4,096. The event and datagram loops also have
finite work limits.

## On return

Read the numbered [Result](application.omg). Its outcome uses the
[fetch constants](../fetch.omg). Submitted records provider acceptance
of CONNECT. Sent counts queued application frames. Neither proves peer
receipt. Closed and close_code record the remote WebSocket Close. OK
requires both Close directions, remote stream FIN, provider collection
and socket release. Inspect the close code separately. Cancellation
discards the provider session without a final flush. Side effects
already visible to either side cannot be rolled back.

The Omega case and field identifiers are for application serialization.
The HTTP settings identifier, WebSocket opcodes and close codes are
independent protocol values.
