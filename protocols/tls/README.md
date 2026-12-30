# TLS outer records

Use `{network_tls_records}/record.omg` on an aligned stream prefix. A complete
record consumes exactly five header bytes plus the declared payload. A
partial header preserves the content type and legacy version when available.
For NeedMore, retain the prefix and append further bytes. Set eof only for a
definitive transport end. Truncated and End are distinct outcomes.

Unknown permits the TLS 1.2 ciphertext envelope, up to 18,432 payload bytes.
Cleartext limits records to 16,384 bytes. Protected13 requires an outer
application-data record with version 0x0303 and up to 16,640 bytes. Use a
profile only when the caller knows the record context. The legacy version
does not identify the protocol negotiated by peers.

Complete describes framing only. This library neither authenticates records
nor inspects encrypted payloads. See [provider decisions](../../docs/encrypted-transports.md).
