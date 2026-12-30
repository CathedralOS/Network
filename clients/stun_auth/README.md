# Authenticated STUN Binding

Use [binding.omg](binding.omg) for RFC 8489 short-term requests and
successes with a prearranged algorithm. The
[example](../../tests/stun_auth/main.omg) supplies complete messages and
checks the results. The hosted OpenSSL package requires Linux x86-64,
libcrypto.so.3 and explicit ForeignCodeExecution. Keep the sibling
[Cryptography checkout](https://github.com/CathedralOS/Cryptography/commit/935cf7cfb47a8a5f926555d493227c04eff45a64cfbc4c4634259c5424a64cb5)
and loader configuration trusted.

1. Bind the provisioned key bytes, expected username, algorithm and
   transaction to the exact authorized peer and local endpoint. Obtain
   a fresh unpredictable 96-bit transaction ID from a trusted random
   source. Use the prepared password bytes directly as the HMAC key.
   This profile accepts 1–512 key bytes. Use high-entropy credentials.
2. Call `request` with the ID, username, key and algorithm. Use
   `envelope.SHA256` for a full MESSAGE-INTEGRITY-SHA256 attribute or
   `envelope.LEGACY` for a peer explicitly requiring MESSAGE-INTEGRITY.
   Never infer the accepted algorithm from an incoming packet. Never retry
   a failed check with a different algorithm. Send only the returned
   length. Zero indicates failure and invalidates the whole buffer.
3. A responder checks the peer first, then calls `accept` with its
   independently selected identity, key and algorithm. Only `verified`
   permits using the returned ID. Provide the observed address to
   `success`. Apply authorization and replay limits before replying.
4. The requester calls `result` with the expected ID, key and algorithm
   after checking the sender, socket and outstanding deadline. Family
   zero means refusal. Retire the transaction on acceptance. For a signed
   Binding error use `error_code` with the same association and checks.
   Zero means no authenticated status. The [consent client](../ice_lite/)
   acts on a verified 403.

The tag covers the original bytes and padding before its attribute, with
the header length adjusted through the tag. FINGERPRINT is required last.
The packet limit is 4096 bytes. There is no socket, automatic peer
selection, password preparation, retransmission, replay cache, long-term
credential exchange, outgoing error builder, TURN allocation or ICE
checklist here. The [unauthenticated Binding client](../stun/) has its
own distinct response policy.

## Verification

Run `make check-protocols/stun` and `make -f tests/stun_auth/Makefile`.
The pure suite checks offsets, padding, repeated and misplaced tags,
truncation and fingerprint failures. The hosted tests verify RFC 5769
sections 2.1 and 2.3 with their original nonzero padding and full tags.
They check the complete Binding request and IPv4 success
against aioice 0.10.1 using the sample key in the test, `left:right`,
the RFC ID and 192.0.2.1 port 32853. Both aioice messages use
`Message.add_message_integrity`. For SHA-256 the same prefixes were
checked with OpenSSL dgst and the fingerprints with Python binascii.
A changed IPv4 mapping with a recomputed valid fingerprint passes
framing and fails authentication. Tests also reject the wrong ID, user,
key, algorithm and insufficient output space.
