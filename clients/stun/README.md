# STUN Binding client

`network_stun_client` operates one unauthenticated Binding transaction
over an authorized UDP channel. The caller owns the clock, random ID,
socket and authority. No discovery, automatic contact or peer redirection
occurs. Only use servers authorized for learning the client's public
address. A mapped address describes this server's observation of this
socket at that time. Further use requires independent policy checks.

1. Assign a nonzero, collision-free peer key to the exact remote endpoint
   and local socket. Use a fresh unpredictable 96-bit ID from an established
   provider for each transaction. The client detects immediate ID reuse.
   Pass monotonic milliseconds and an exclusive absolute deadline to
   `binding.begin`.
2. Call `prepare` when READY or the next timer falls due. It reserves
   one 28-byte request and advances the generation. A zero length gives
   no send permission. On WouldBlock retain the bytes and reservation.
   Recheck the grant, generation and SENDING state before every write.
   Confirm the entire datagram or a hard failure with `confirm`.
3. Validate the sender's network address, port, scope and local socket
   before supplying its trusted key to `receive`. Ignore unaccepted replies.
   Accepted replies must also match the ID. Retransmission uses the same
   bytes. COMPLETE carries `result.mapped`. ERROR carries a numeric error
   and never causes a redirect. A required fingerprint checks framing only.
4. Call `poll` at `next` while WAITING and enforce `deadline` in every
   active phase. Call `cancel` on revocation. Discard any outstanding
   reservation on a terminal state. Late responses may finish the
   transaction while a retransmission is being prepared.

The initial RTO is 500–60,000 milliseconds. Allow 1–7 sends. In the
standard seven-send profile the retry intervals double, followed by a
final wait of 16 times the initial RTO. The independent deadline may
shorten any wait. The caller limits concurrent transactions.

This profile provides no authenticated STUN, ICE connectivity checks,
TURN allocations or transport encryption. Do not expose the fixed test
ID or fixture clock as a production default.

Run `make check-clients/stun` and `make check-protocols/stun` for pure
comparisons. With coturn installed run `make -f tests/stun/Makefile`.
The fixture starts a STUN-only process on loopback port 30630 with
TCP, DTLS, TLS, TURN and CLI disabled. It binds clients on port 30631
and validates exact sender, transaction ID, CRC and mapped address
against both 127.0.0.1 and ::1. The listener and temporary files are
removed on exit. Linux x86-64 needs IPv6 loopback enabled.
