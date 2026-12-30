# TURN messages

The [client](../../clients/turn/) uses this narrow RFC 8656 wire profile.
Encode Allocate, Refresh, CreatePermission and Send indications. Decode
401 challenges, authenticated-response layouts and Data indications. Read
only `valid` messages. Validate integrity with the expected key and ID in
the client before using control data. A fingerprint detects corruption.

At most 4096 bytes, 32 attributes and 127 bytes per credential field.
Only IPv4 addresses are accepted. Unknown attributes, repeated singleton
fields, negotiation cookies and any trailer after MESSAGE-INTEGRITY except
a final valid FINGERPRINT are rejected. Control prefixes require an
authentication tag before transmission. An encoder returning zero may
have overwritten bytes in its output buffer.

Run `make check-protocols/turn` for native and Psi tests. The response
vectors came from the local synthetic coturn 4.6.1 fixture.
