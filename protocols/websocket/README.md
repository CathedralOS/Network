# WebSocket framing and message state

`network_websocket` implements the RFC 6455 frame layer and a bounded per-sender receive machine in pure Omega. The host must already have completed the opening handshake. There is no socket, random number generator or cryptographic provider in this package.

## Using the frame codec

Import `{network_websocket}/wire.omg` as `ws`. Call `|ws|::decode(bytes, from_client)` on bytes beginning at one frame. The direction selects the required mask bit. `SHORT` means retain this prefix and retry with more bytes. On `OK`, advance by `frame.consumed`. The frame reports opcode, FIN (`final`), mask, payload offset and length. `copy_payload(bytes, frame, output)` unmasks the payload into caller storage and returns false without writing when it does not fit.

`encode(output, opcode, final, from_client, mask, payload)` returns bytes written or zero without changing the output. Each client frame requires a fresh unpredictable 32-bit key supplied by the caller, including for an empty message. For a server frame supply zero. The encoder emits canonical short, 16-bit or 64-bit lengths. This is a frame writer. The caller owns valid outbound fragmentation, text and close payloads.

## Receiving messages

Use a zero-initialized `messages.omg` Stream per direction and call `receive(@mutable stream, bytes, from_client)` on the next frame prefix. Check `event.status` before reading its fields. A short or rejected frame does not advance state. Stop the connection on protocol errors. `event.frame` gives the same wire view as decode. For data, `event.opcode` gives the initial text or binary opcode even on continuations. Copy each payload at `event.message_offset` in your own message buffer. Consume the whole message only once `event.complete` is true. An earlier fragment alone can end within a UTF-8 sequence.

Ping and pong yield separate complete control events while preserving partial data. The caller sends any required replies. A close event reports a status code or zero for no code, checks the reason text and ends that receive stream. The peer direction has independent state.

## Profile and tests

- RFC 6455 §§5–8. Check masking direction, canonical lengths, high length bit, opcode, final control frames, the 125-byte control limit, continuation ordering and UTF-8 across fragments. Reserved extension bits return UNSUPPORTED. Reserved opcodes and malformed frames return INVALID.
- The close profile accepts codes 1000 through 1014 except 1004–1006, plus 3000 through 4999. Extension-specific codes, extension negotiation, compression, handshake validation, heartbeat policy, response scheduling and connection teardown are outside this package.
- Frame and total message payloads are capped at 1 MiB. A message can have at most 256 data fragments. Exceeding either budget returns LIMIT. Controls do not count as data fragments.

Run `omega build --compare-tests --build-dir build/websocket protocols/websocket/build.omg` at the repository root. Fixtures include RFC 6455 §5.7’s masked Hello, fragmented text interleaved with a ping, extended sizes, partial input, malformed UTF-8, refusal cases and close events.
