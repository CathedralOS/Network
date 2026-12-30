# Decode a TCP application message

Use [tcp.omg](tcp.omg) for an explicitly selected protocol over ordered
bytes. A decoder is trusted Omega source linked at build time. The
`Decoder<State>` trait declares no I/O authority. The contract checks
progress, bounds and field spans before exposing a message. The decoder
owns protocol semantics.

- For a protocol implementation, follow [RESP2](../resp/). Its pure
  adapter accepts nested replies incrementally and exposes lengths
  and counts without message content.
- For ordered byte slices from a user-space stream, call
  `tcp.advance::<State, Handler>` directly. The [counted message example](tcp_tests.omg)
  reads a split length-prefixed value followed by another message.
- For recorded TCP segments, use [extension.omg](../streams/extension.omg)
  with one sender and one decoder state per direction. The
  [worked observer](../streams/tests/extension.omg) shows a message
  split over packets 2 and 5 followed by another in packet 5.

## Implement the decoder

1. Declare `Handler satisfies |tcp|::Decoder<State>`. Keep partial
   protocol state in the caller's `State`. Implement `schema` with
   version 1, a positive maximum message length in bytes and the
   maximum local field code. The service port comes from the caller.
2. Implement `read` for a nonempty contiguous slice. `context.client`
   means sent toward the selected service. `context.prefix` counts
   earlier bytes of **this message**. The callback cannot see more
   than `maximum - prefix` bytes. Stop after one message even if the
   slice contains more.
3. Return a `Step` according to this table. Only a complete message
   carries observations. Count new bytes in `consumed` and use
   message-relative offsets for field spans, including fields that
   began in a previous call.
4. For a complete message, use `add` up to 16 times. Codes are positive,
   unique and strictly increasing. Each numeric value has a nonempty
   span inside the message. Codes belong to this decoder. The caller
   maps codes to its own names. Process only the first `count` fields.
   A message span can cross packets. Never publish it as a byte range
   in the completion frame.

| Status | New bytes | Caller action |
| --- | --- | --- |
| More | All supplied | Add to the prefix. Continue on the next slice |
| Message | One through all supplied | Publish the complete message. Reset the prefix to zero and continue with the remaining slice |
| Invalid, Unsupported, Limit | Zero | Stop this direction and preserve the reason |
| Rejected | Zero | Stop. The input context or result violated the contract |

`advance` converts `More` at the maximum length into `Limit`. It
rejects zero-progress messages, excessive consumption, duplicate
codes and out-of-message spans. Do not feed a failed decoder more
bytes. Its state may have changed before rejection. A nonzero prefix
at EOF denotes a partial message.

## Use capture evidence

Give `extension.begin` every segment after [checking repeats](../streams/#handle-repeats-before-parsing).
Pass the same explicitly chosen port throughout the direction. While
`batch.position < batch.length`, call `extension.next::<State, Handler>`
with the same segment payload. Publish a result only when
`message.number != 0`. This one-based number counts messages sent in
one direction. `start` and `packet` identify its first and last input
packets. `offset` starts at zero for the sender's first payload byte.

Inspect `extension.status` for gaps, resets, truncation, overlap,
midstream starts and partial messages. A decoder never receives bytes
after a sequence error. Connection pairing, retransmission validation,
out-of-order assembly and cross-direction cancellation belong to the
caller.

For diagnostics, save `sender.tcp.status` immediately before `begin`.
After draining the batch, call `extension.stopped` with that previous
status, the segment and the repeat check's outcome. `Code::Clear`
means no new failure. A terminal [finding](../streams/diagnosis.omg)
can identify the interrupted message's start packet and byte offset
in `detail`. A partial message without a FIN remains provisional.

## Reuse the decoder in inspect

The [shared profile](../../tools/inspect/views/events/extension.omg) maps
numeric observations to registered field IDs. See [RESP2](../../tools/inspect/views/events/resp.omg)
and [Git v2](../../tools/inspect/views/events/git.omg) for the two profile
bindings. Each supplies a field mapping, a decoder and a storage type.

To enable [ordered replay](../../tools/inspect/guides/events.md#replay-a-complete-flow),
bind the same profile in [replay.omg](../../tools/inspect/views/large/replay.omg)
through `checked_messages`. Only profiles using the shared consumer
honor its `verify_messages` mode. The silent pass must suppress all
rendering, predicates and event counts. It must report both terminal
statuses. The renderer then starts with fresh decoder state.

Run `make check-analysis/dissector check-analysis/streams`.
