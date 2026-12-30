# WebSocket over HTTP/2

Use [session.omg](session.omg) for one or two RFC 8441 tunnels on a new,
authenticated HTTP/2 connection. This pure package owns parsing and
framing. The caller owns the grants, TLS transport, fresh random bytes
and a deadline. The [Linux host](../../../hosted/wss2/) supplies these
under explicit authority. For a classic HTTP/1.1 upgrade see [the opening
handshake](../). No fallback occurs between these protocols.

## Connect

1. Start with a zeroed `Session`. Call `queue` once for stream 1 and
   optionally again for stream 3. Supply the application's exact approved
   canonical WSS URL including path and query, the initiating HTTPS origin
   without a trailing slash, the approved numeric endpoint and the
   independently requested URL. For example, `wss://echo.example/a` is
   permitted under `https://echo.example` only when that exact URL
   and a port 443 endpoint are authorized. Stop on false.
2. Only same-origin DNS names are accepted. Both streams must share
   the endpoint including its grant identity. The host must independently
   authorize that numeric route. The client cannot discover where a
   socket is connected, authenticate its peer, or establish trust from
   a nonzero number. Connect only to `session.route.endpoint`, verify the
   certificate chain and the first `route.size` bytes of `route.server`,
   and require exactly `h2` over ALPN before releasing any bytes.
3. Call `begin` with at least 5129 bytes of output space. Fail on zero.
   Send exactly the returned number of bytes, the connection preface and
   SETTINGS disabling push. The first peer SETTINGS must enable extended
   CONNECT and accommodate the requested stream count. Only then can
   [never-indexed CONNECT headers](request.omg) leave the client.

## Require a subprotocol

After queuing a stream and before `begin`, optionally call
`require_protocol(session, stream, token)` with stream 1 or 3 and one
case-sensitive HTTP token of 1–128 bytes. Stop on false. This adds
a never-indexed field and counts it against the peer's header limit.
Only an exact single selection on that stream can open the tunnel.
A sibling's choice cannot satisfy it. Omit the call to forbid selection.
Rebuild callers because the decoder stores a token per stream.

## Attach one browser credential

A trusted host can call `queue_profile` with the same arguments and
a final slice of preselected cookie bytes, possibly empty. Supply at
most 4,096 printable ASCII bytes. The whole encoded opening must fit
5,120 bytes. The cookie uses the never-indexed representation. This
mode requires a fresh session and excludes a second tunnel.

Only consume `session.decoder.opening` on Opened. It contains the
regular fields of the successful response, excluding the status and
any interim sections. It preserves order and duplicates up to 64
fields and 16 KiB including delimiters. An overflow stops the session.
Keep requests, responses and HPACK storage private. The host owns
cookie selection, response policy and authorization of each change.
Rebuild consumers for the added Decoder fields.

## Drive the exchange

- Use `next` with the unconsumed input suffix. Advance by
  [Event.consumed](events.omg), even when zero. Flush exactly `write`
  bytes before calling again. `Read` means more bytes are needed.
  For `Progress` continue with the suffix, including an empty slice.
  Buffered DATA may still contain several frames. EOF before `Complete`
  is a failure.
- On `Opened`, `Text` or `Binary`, use `event.stream` to select
  `session.tunnels[stream / 2]`. Complete messages occupy the first
  `event.length` bytes of its `message` array until the next call.
  Keep contents private. `send` accepts a single final Text, Binary or
  Close payload for an open stream. Validate its result before writing.
- Supply an unpredictable OS-generated 32-bit mask for both `next`
  and `send`. Consume it whenever `event.masked` is true. Never reuse a
  consumed key, including for automatic Pong and Close responses.
- `Closed` reports a peer Close. Flush the indicated reply or empty
  END_STREAM. Continue driving the connection until `Complete` confirms
  a closing handshake and remote END_STREAM for every queued tunnel.
  `Refused`, `Invalid` and `Limit` stop the entire connection. Discard
  state and any unsent output on error. Do not retry automatically.

## Renew flow control

Call `renewable` once before `begin` for extended exchanges. Keep the
same 5129-byte output buffer available on every turn. HTTP/2 starts
with 65,535 bytes of connection credit. A peer can grant less on a
stream, even reducing its remaining credit below zero. In this mode
the client keeps one encoded frame per stream until enough credit
arrives. An accepted send consumes its mask even when `write` is zero.
Do not resubmit the payload. Drive `next` to send any remaining bytes
under their original mask and flush each output before continuing.
A sibling stream with credit can proceed independently.

Check `session.limits.pending[stream / 2].length` for a nonzero pending
write before submitting another on that stream. A concurrent second
send or a required Pong or Close while that slot is occupied ends the
connection with Limit. A pending Close reply can finish after remote
END_STREAM. Complete requires both directions to finish.

The client returns consumed credit at 32,768 bytes per connection
and per active stream. It counts padding and waits until the caller
drains the entire DATA frame. Connection grants stop at 16 MiB total.
Enforce your own transport deadline even at zero credit. Rebuild
consumers for the new `Limits` fields and two 4104-byte buffers.

## Bounds

- A shared HPACK decoder handles interim responses, CONTINUATION and
  dynamic references. Compressed and decoded sections each fit in
  16 KiB and the decoder accepts up to 128 fields. No extensions,
  redirects or trailers. Cookies are restricted
  to the explicitly credentialed entry.
- By default, at most 1024 peer HTTP/2 frames of at most 16 KiB each. The connection
  allows 65,535 DATA bytes in each direction across the two streams,
  including WebSocket framing and padding. No receive credit is
  replenished. An attempted write beyond the available flow-control
  window stops with `Limit`, even if an update might arrive later.
- Extended sessions accept at most 65,536 peer HTTP/2 frames and
  16 MiB of DATA in each direction across both streams. Frame and
  message size bounds stay the same.
- Each stream has a 4096-byte message limit and independent continuation,
  UTF-8 and Close validation. Incoming Ping and Pong can interleave with
  fragments. Outbound messages use one masked frame. Use a fresh session
  for another exchange. No HTTP/2 connection pooling or stream reuse.

Run `make check-clients/websocket/http2` at the repository root for
[portable native and Psi cases](tests.omg), including crossed stream
order, split frame headers, shared HPACK and negative policy tests.
