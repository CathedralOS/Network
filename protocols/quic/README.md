# QUIC clear prefixes

`wire.read` takes a captured packet prefix and the number of bytes remaining
in the UDP payload. It follows RFC 8999 and the long-header layouts of
RFC 9000 and RFC 9369. It also reads general 1, 2, 4 and 8-byte QUIC
integers. See the [passive adapter](../../analysis/quic/) for dispatch.

- Check status before advancing. Complete means the declared layout fits
  and the packet is present. Advance by `extent` to try the next packet.
  A capture cut reports Short. An impossible enclosing length reports
  Invalid. Short-form packets and unknown versions are Unsupported.
- With nonzero `ids_end`, destination bytes begin at offset 6 and source
  bytes end just before `ids_end`. Their respective sizes are `destination`
  and `source`. Offsets refer to the slice passed to this call. The known
  versions limit connection IDs to 20 bytes. The invariant format allows
  longer IDs. Versions 1 and 2 assign different types to the same bits.
- Initial packets have a token length integer at `ids_end`. The transmitted
  Length at `length_at` counts the bytes following the clear prefix.
  Retry and Version Negotiation consume the remainder of the datagram.
  No transmitted Length exists for those forms.

This reader checks framing only. It makes no claim of packet authenticity,
valid negotiation, matching IDs, minimum datagram padding or a live
connection. It does not read protected fields. Use the [hosted HTTP/3
provider](../../hosted/http3/) for endpoint operations.

Run `make check-protocols/quic`. Tests include RFC 9000 Appendix A integer
examples, truncation at every prefix boundary, an overlong ID, absent or
oversized payloads, negotiation and both type mappings.

## Datagram routing fields

Use `destination.read(datagram, id_length)` for a complete UDP payload
at a receiver that knows its connection ID width (1–20 bytes). Only a
`Complete` result supplies a usable `offset` and `length`. Compare the
**entire** ID with a live local registration. The fields are public and
do not establish identity, rights, path ownership or freshness. Forward
the original bytes to the endpoint for validation.

The reader walks at most 16 coalesced packets, requiring identical
destination bytes and widths. A short header ends the walk. Protected
packets need the fixed bit and space for a sample of 16 bytes starting
four bytes after the packet number offset. Version Negotiation and Retry
are standalone. The reader reports `zero_tail` for quiche's all-zero
datagram fill immediately after an Initial ending before byte 1200
in an exactly 1200-byte payload. It leaves that fill in place.
Unsupported versions, zero-length IDs, fixed-bit greasing and datagrams
over 65,527 bytes are outside this profile. See the
[DoQ replay](../../tests/differential/README.md#quic-connection-attempts).

## Packet protection framing and frame walker

- [protection.omg](protection.omg) provides pure (`reaches none`) RFC 9001
  (v1) and RFC 9369 (v2) Initial salts, version-dependent HKDF labels,
  header-protection unmasking into a bounded AAD buffer, RFC 9000 Appendix A.3
  packet number reconstruction, AEAD nonce construction, and 1-RTT short-header
  framing without holding secrets or invoking cryptographic primitives.
- [frames.omg](frames.omg) walks decrypted QUIC frame payloads with proved
  forward progress and slice containment across `PADDING`, `PING`, `ACK`,
  `ACK_ECN`, `RESET_STREAM`, `STOP_SENDING`, `CRYPTO`, `NEW_TOKEN`, `STREAM`,
  flow-control frames, `NEW_CONNECTION_ID`, `RETIRE_CONNECTION_ID`,
  `PATH_CHALLENGE`, `PATH_RESPONSE`, `CONNECTION_CLOSE`, and `HANDSHAKE_DONE`.
