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
  the complete, untruncated packet. Zero means no reply. The peer must
  authenticate USERNAME, PRIORITY and ICE-CONTROLLING. Lock the remote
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
consent freshness or DTLS media service. Use external rate limits and
revoke grants explicitly. See the [isolated test](../../tests/ice/).
