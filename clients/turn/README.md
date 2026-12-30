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
4. Refresh before expiry, or request a zero lifetime and confirm deletion.
   Retransmit identical bytes within ten seconds for a pending operation.
   On timeout, revocation, clock failure or transport change, call `cancel`,
   close the socket and discard state. Local cancellation cannot guarantee
   server deletion.

This is an explicit classic interoperability profile. It uses the legacy
MD5 key derivation and HMAC-SHA1 required by classic TURN. There is no
credential negotiation, silent fallback, stale nonce recovery, ChannelBind
or TCP relay. UDP provides no confidentiality. Indications have no MAC and
need independent application authentication. Use dedicated credentials
and an isolated trusted path. Never treat this as a secure media channel.

Run `make -f tests/turn/Makefile` with TShark, gzip, coturn, iproute2, unshare, OpenSSL
and the [pinned sibling checkout](../../docs/verification.md). The test
creates a disconnected namespace. Only this synthetic fixture uses fixed
IDs, ticks and credentials and enables loopback relay. Its independent
peer checks the 9-byte request and returns a 5-byte reply. Negative controls
cover a wrong key, replay, peer mismatch, rollback, expiry and grant mismatch.
