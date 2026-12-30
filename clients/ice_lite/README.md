# One controlled ICE Lite pair

Use [pair.omg](pair.omg) with a preauthorized UDP host candidate and an
independently provisioned remote candidate. This is the controlled side
of the connectivity check and nomination in RFC 8445. The full peer
chooses the pair. No socket, signaling service or clock is implicit.
The [STUN provider](../stun_auth/) supplies message authentication.

- Start with a fresh zeroed Pair per local socket, remote address, port
  and scope, and signaling generation. Give that exact association a
  nonzero peer key. Supply both signaled ICE username fragments (4–128
  ice-chars each), a high-entropy local ICE password (22–256 ice-chars)
  and an exclusive authorization expiry in caller monotonic ticks.
  Treat the structure as private credential material. Do not copy it
  into logs or hand it to a peer.
- Check the datagram sender before passing its key to `prepare`. Supply
  the complete, untruncated packet. Zero means no reply. Connectivity checks
  require authenticated USERNAME, PRIORITY and ICE-CONTROLLING. Lock the remote
  tie breaker at first successful handoff. Reject role conflicts silently.
  This endpoint recognizes the STUN MESSAGE-INTEGRITY profile used by
  ICE. Do not negotiate the authentication method from an incoming packet.
- Retain the exact reply and `serial` while blocked. Serialize operations.
  Before sending, check the external grant and `may_reply`. Send only
  those bytes to the approved endpoint. Confirm the matching ticket with
  true only after a whole datagram was sent. Use false for abandonment.
  A failed send cannot select the pair. The peer can retry. Matching
  retransmissions can be answered again. They cannot extend the grant.
- `selected` requires an authenticated USE-CANDIDATE and successful reply.
  It does not authorize application traffic or provide confidentiality.
  Check grants separately. Expiry, backward time and `close` permanently
  close this instance. Start a fresh credential generation on ICE restart.
  Zeroing local fields cannot guarantee removal of copies from memory.

This profile has one component. There is no full-agent checklist, role
switch, peer-reflexive admission, TURN allocation, trickle signaling,
or DTLS media service. Use external rate limits and
revoke grants explicitly. See the [isolated test](../../tests/ice/).

## Keep outbound consent fresh

[consent.omg](consent.omg) is an opt-in RFC 7675 profile for that same
pair. Use **monotonic milliseconds** from the original `pair.start`
onward. The [live consumer](../../tests/ice/exchange.omg) shows both
directions sharing a single UDP socket.

1. Call `begin` after nomination with the independently signaled remote
   ICE password. It reverses the username fragments for outbound checks.
   The first check is due immediately. No application traffic is permitted
   until a matching authenticated success arrives.
2. When `due`, call `prepare` with a fresh unpredictable 96-bit transaction
   ID and a separate uniform 16-bit random sample. Retain only the
   reported bytes and `state.consent.serial`. Check `may_send` and the
   external grant immediately before sending one datagram to the exact
   peer. Call `confirm` once with the handoff result. Never retransmit.
   The next attempt is due 4 to 6 seconds after handoff or abandonment.
3. Verify the complete sender address and local socket before calling
   `receive`. A response must match a sent, unconsumed transaction less
   than 30 seconds old. [Eight slots](pending.omg) cover the shortest
   interval. The owner must ensure unique IDs beyond this history.
   Ignore unrelated responses. Answer the peer's own checks with
   `pair.prepare`, including authenticated Binding requests without ICE
   attributes. These never refresh outbound consent.
4. Before every application send, recheck both the grant and `permitted`.
   Stop at the earlier of the original grant expiry and 30 seconds since
   the last authenticated success, or the initial 30-second deadline.
   A verified 403 closes the pair immediately. Other authenticated
   errors consume one check without renewing consent. Backward time and
   either expiry close both directions. The owner calls `pair.close`
   on external revocation, authenticated transport closure or shutdown.
   Never restart with the same credentials.

The numbered `Evidence` cases describe the received result, including
field 1 on `Refused` for the STUN error code. Only the current
`permitted` decision applies to the next send. Keep the pair and both
passwords private. There is no media channel, DTLS handling or implicit
scheduler.
