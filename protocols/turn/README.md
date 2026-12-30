# TURN messages

The [client](../../clients/turn/) uses this narrow RFC 8656 wire profile.
Encode Allocate, Refresh, CreatePermission, ChannelBind and Send indications. Decode
401 challenges, 438 responses to those four control methods,
authenticated-response layouts and Data indications. Read
only `valid` messages. Validate integrity with the expected key and ID in
the client before using control data. A fingerprint detects corruption.
Allocate errors share a message type. Check `error` for 401 or 438 before
interpreting the challenge. A syntactically valid 438 may lack integrity.
Only [the client](../../clients/turn/#handle-an-expired-nonce) decides
whether a retry is permitted.

At most 4096 bytes, 32 attributes and 127 bytes per credential field.
Use `challenge_for` with the approved peer family. IPv6 requests include
REQUESTED-ADDRESS-FAMILY in both Allocate messages. The original `challenge`
and a zero-initialized Allocate peer keep the IPv4 default. XOR addresses
must have exactly 8 or 20 value bytes according to family. Public `Message`
and `Span` field IDs identify decoded values for serializers. Offsets refer
to the original datagram. Avoid exporting credentials and nonces.

Unknown attributes, repeated singleton
fields, negotiation cookies and any trailer after MESSAGE-INTEGRITY except
a final valid FINGERPRINT are rejected. Control prefixes require an
authentication tag before transmission. An encoder returning zero may
have overwritten bytes in its output buffer.

Use [channel.omg](channel.omg) for one UDP ChannelData message. The
encoder omits padding. The reader accepts the exact size or padding to the
next four-byte boundary and returns only the payload. A zero start means
failure. Neither a channel number nor a decoded message proves that a
binding exists. The [client](../../clients/turn/) owns that decision.

Run `make check-protocols/turn` for native and Psi tests. The response
vectors came from the local synthetic coturn 4.6.1 fixture.
