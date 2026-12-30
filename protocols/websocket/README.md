# WebSocket framing and message state

`network_websocket` implements the RFC 6455 frame layer and a bounded per-sender receive machine in pure Omega. The host must already have completed the opening handshake. There is no socket, random number generator or cryptographic provider in this package.

## Using the frame codec

Import `{network_websocket}/wire.omg` as `ws`. Call `|ws|::decode(bytes, from_client)` on bytes beginning at one frame. The direction selects the required mask bit. `SHORT` means retain this prefix and retry with more bytes. On `OK`, advance by `frame.consumed`. The frame reports opcode, FIN (`final`), mask, payload offset and length. `copy_payload(bytes, frame, output)` unmasks the payload into caller storage and returns false without writing when it does not fit.

`encode(output, opcode, final, from_client, mask, payload)` returns bytes written or zero without changing the output. Each client frame requires a fresh unpredictable 32-bit key supplied by the caller, including for an empty message. For a server frame supply zero. The encoder emits canonical short, 16-bit or 64-bit lengths. This is a frame writer. The caller owns valid outbound fragmentation, text and close payloads.

## Receiving messages

Use a zero-initialized `messages.omg` Stream per direction and call `receive(@mutable stream, bytes, from_client)` on the next frame prefix. Check `event.status` before reading its fields. A short or rejected frame does not advance state. Stop the connection on protocol errors. `event.frame` gives the same wire view as decode. For data, `event.opcode` gives the initial text or binary opcode even on continuations. Copy each payload at `event.message_offset` in your own message buffer. Consume the whole message only once `event.complete` is true. An earlier fragment alone can end within a UTF-8 sequence.

Ping and pong yield separate complete control events while preserving partial data. The caller sends any required replies. A close event reports a status code or zero for no code, checks the reason text and ends that receive stream. The peer direction has independent state.

## Incremental input

Use a zero-initialized `messages.Cursor` per sender when keeping an entire
frame would be costly. Call `read(@mutable cursor, fresh, from_client)`
and advance by `step.consumed` in this slice. Keep the direction constant.

- On `SHORT`, supply only new bytes. The cursor keeps a header of at
  most 14 bytes, mask position, partial close code, UTF-8 validation
  and message state. It retains no application payload.
- On `OK`, process `step.event`. Its `frame.consumed` counts **all**
  bytes of this frame across calls. Feed any remaining suffix separately.
  Frame offsets start at the original header. They cannot index the
  current slice alone when a frame spans inputs.
- Any other status stops this cursor. A failed or incomplete frame
  leaves the committed `cursor.stream` unchanged. At end of input,
  `cursor.size != 0` indicates an unfinished frame and
  `cursor.stream.opcode != 0` indicates a fragmented message in progress.

For a header alone use `wire.read_header`. On `OK`, `offset` is the full
header size, including the mask key if present. Payload availability
is unknown and `consumed` remains zero. Use `wire.decode` or
`messages.receive` for contiguous payload access.

## Profile and tests

- RFC 6455 §§5–8. Check masking direction, canonical lengths, high length bit, opcode, final control frames, the 125-byte control limit, continuation ordering and UTF-8 across fragments. Reserved extension bits return UNSUPPORTED. Reserved opcodes and malformed frames return INVALID.
- The close profile accepts codes 1000 through 1014 except 1004–1006, plus 3000 through 4999. Extension-specific codes, extension negotiation, compression, handshake validation, heartbeat policy, response scheduling and connection teardown are outside this package.
- Frame and total message payloads are capped at 1 MiB. A message can have at most 256 data fragments. Exceeding either budget returns LIMIT. Controls do not count as data fragments.

Run `omega build --compare-tests --build-dir build/websocket protocols/websocket/build.omg` at the repository root. Fixtures include RFC 6455 §5.7’s masked Hello, fragmented text interleaved with a ping, extended sizes, partial input, malformed UTF-8, refusal cases and close events.

## Buffering transport chunks

Use [messages.buffered](messages.omg) when a server frame can span
several reads and the next transport chunk may include another frame.
Supply a fresh Stream per direction, fixed storage and a retained byte
count initially zero. Provide a nonempty chunk and a per-frame payload
limit. The caller also bounds the cumulative message length.

Advance by `Step.consumed` on SHORT or OK. SHORT retains the prefix,
OK leaves exactly one complete frame at the start of storage and
resets the count. Inspect the frame before reusing that storage.
Stop on any other result. A declared payload over the cap fails at
header completion. The [HTTP/2 caller](../../clients/websocket/http2/tunnel.omg)
keeps separate buffers and close state for each CONNECT stream.
