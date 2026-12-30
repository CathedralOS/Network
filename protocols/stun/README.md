# STUN Binding datagrams

Pure Omega `network_stun` reads individual RFC 8489 Binding request,
success and error datagrams and writes requests and successes. No socket,
clock, credentials or randomness source is attached. Use
[the client](../../clients/stun) for transaction state and peer checks.

Pass one complete UDP payload to `wire.decode`. Only OK permits using
the result as a Binding message. SUCCESS requires a single
XOR-MAPPED-ADDRESS. Address family 1 uses the first four bytes and
family 2 all sixteen bytes, in network order. Ports are host integers.
The IPv6 mask includes the transaction ID. ERROR exposes the numeric
ERROR-CODE. Ignore untrusted text and alternate destinations. Unknown
comprehension-required attributes, including integrity-dependent
profiles, return UNSUPPORTED. Unknown optional attributes are skipped.
A legacy MAPPED-ADDRESS never substitutes for the XOR address.

The profile bounds each message to 4,096 bytes and 64 attributes.
Check SHORT, INVALID, BAD_FINGERPRINT, LIMIT and UNSUPPORTED separately
when preserving packet evidence. Length and padded attribute boundaries
must consume the entire datagram. When present, FINGERPRINT must be last
and pass its CRC check. This detects framing errors and provides no
authentication. Never treat a mapped address as proof of identity,
reachability or authority.

`request` and `success` take a 12-byte ID and a boolean controlling the
final fingerprint. A positive return value is the complete encoded
length. Zero means refusal or insufficient output.

Run `make check-protocols/stun` to compare native and Psi execution.
Tests isolate RFC 5769 sections 2.2 and 2.3 address vectors with their
original IDs, adjusting outer lengths to omit authenticated attributes.
The [independent coturn fixture](../../tests/stun/Makefile) exercises
fingerprinted Binding requests and replies on both loopback families.

## Short-term credential framing

`wire.inspect_envelope` parses one request or success with a single
full-width MESSAGE-INTEGRITY or MESSAGE-INTEGRITY-SHA256 and a mandatory
final fingerprint. Any intervening or repeated tag is invalid. The
request carries exactly one visible-ASCII USERNAME of 1–508 bytes.
The parser preserves ICE priority and role attributes for observation.
`wire.inspect_error` is separate and accepts only a Binding error with
one ERROR-CODE before the integrity tag. `Address` and `Message` carry
stable member IDs for external evidence formats.

**This structure is unverified.** OK means only that the fields fit the
profile. Use the [authenticated client](../../clients/stun_auth/) to
check the message. The ordinary `wire.decode` still rejects credentialed
messages. The two construction helpers `named_request` and
`append_integrity` operate on intermediate bytes. Use the authenticated
client to construct complete packets.
