# TURN client

One IPv4 or IPv6 UDP allocation, one pinned peer and one outstanding transaction.
See the [coturn exercise](../../tests/turn/main.omg) for the socket boundary.
Supply a fresh session, a nonzero grant identifying the server, local socket,
credentials and approved peer, and monotonic seconds. Check that grant and
the exact source address and port **before every datagram**. Supply a new
unpredictable 96-bit ID per transaction. Keep the password outside Network.

1. Send the bytes returned by `begin`. Match the 401 with `challenge`.
   The provisioned realm must match exactly. Treat the nonce as untrusted.
2. Derive a classic long-term key with Cryptography's STUN module. Pass
   exactly 16 bytes to `request` and `confirm`. Authenticate Allocate,
   Refresh and CreatePermission replies before observing state changes.
   The approved peer selects the relay family. Use `confirm` when the client
   socket has the same family, or `confirm_from` with its independently
   pinned STUN family (1 for IPv4, 2 for IPv6) for mixed routes. This
   requires a mapped address in that family. The server may refuse a
   family, and there is no automatic retry with a different one.
   Clear the key after use. A zero result means send nothing.
3. After CreatePermission, use `send` and `receive`. The latter returns
   a borrowed span into that packet. A zero start signals refusal.
   Permissions last 300 seconds. Expiry runs from the request start.
4. Optionally call `bind_channel` after Allocate, with the same key, a
   fresh transaction ID and a number from 0x4000 through 0x4fff. Confirm
   the reply as in step 2. This also creates or refreshes permission.
   Use only `send_channel` and `receive_channel` for data after that.
   They require both the 600-second channel and the 300-second permission
   to be live. Renew with the same number before permission expiry.
   The number stays reserved for this peer through allocation deletion.
5. Refresh the allocation before expiry, or request a zero lifetime and confirm deletion.
   Retransmit identical bytes within ten seconds for a pending operation.
   On timeout, revocation, clock failure or transport change, call `cancel`,
   close the socket and discard state. Local cancellation cannot guarantee
   server deletion.

This is an explicit classic interoperability profile. It uses the legacy
MD5 key derivation and HMAC-SHA1 required by classic TURN. There is no
credential negotiation, silent fallback or TCP relay. UDP provides no confidentiality. Indications and ChannelData have no MAC and
need independent application authentication. Use dedicated credentials
and an isolated trusted path. Never treat this as a secure media channel.

Rebuild consumers that construct exhaustive `Session` literals. Prefer
zero-initialization. The channel profile adds `pending_channel`,
`channel_number` and `channel_expires`. Challenge retries add
`pending_lifetime` and `retried`. Session state is local to the
granted socket and must never be restored from untrusted wire data.

## Handle an expired nonce

An ordinary `confirm` or `confirm_from` rejects an error. If the operation
is still pending and the source, socket, key and grant are unchanged,
[stale.retry](stale.omg) can replace that same request once after a 438.
Supply a fresh ID, the packet and an explicit policy. The default
zero-initialized `Policy.RequireIntegrity` requires a verified integrity
tag. A failed tag always refuses, even under the compatibility policy.

Coturn 4.6.1 returned a fingerprinted 438 without a MAC on the isolated
[fixture](../../tests/turn/#expire-a-challenge). Use
`AcceptFingerprintedChallenge` only when your caller permits an untrusted
challenge on that exact path. A fingerprint provides no peer authentication.
A forged challenge on such a path could consume the one retry. The
`Unauthenticated` case names the trust level of the challenge. Both
successful cases return the length of a new authenticated control request.
Send exactly those bytes to the original server only. A refusal preserves
the pending operation. Discard the output buffer on refusal.

The retry checks the original method, ID and realm, and requires a changed
nonce. It cannot change the requested lifetime, permission target or channel.
It retains the original start time, expiry and ten-second deadline. Only
a subsequent authenticated success can complete the operation. Do not
extend the deadline, accept a second challenge or change server. Cancel
and discard the session on timeout or revocation.

## Verify the profile

Run `make -f tests/turn/Makefile` with TShark, gzip, coturn, iproute2, unshare, OpenSSL
and the [pinned sibling checkout](../../docs/verification.md). The test
creates a disconnected namespace. Only this synthetic fixture uses fixed
IDs, ticks and credentials and enables loopback relay. Its independent
peer checks the 9-byte request and returns a 5-byte reply. Negative controls
cover a wrong key, replay, peer mismatch, rollback, expiry and grant mismatch.
