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

## Visible alerts and ChangeCipherSpec

[control.omg](control.omg) requires aligned records from the beginning
of a sender. Keep a Tracker per direction. Feed each payload chunk in
order and call `finish` once per complete record, including application
data. Report a visible TLS 1.3 ServerHello through the final argument.
A HelloRetryRequest does not set this flag. Do not start a tracker in
the middle of an existing session.

| Evidence status | Meaning |
| --- | --- |
| 0 | Another type of record |
| VISIBLE (1) | One two-byte alert with level 1 or 2, or the single-byte CCS marker 1 |
| OPAQUE (2) | A transition makes cleartext interpretation unsafe |
| OTHER_LAYOUT (3) | Noncanonical payload size, including multiple or fragmented alerts |
| INVALID (4) | Bad alert level, CCS value or incomplete payload |

A CCS record closes the visible window for that direction even if its
marker was malformed. Application data does the same. A TLS 1.3 server
can send its compatibility CCS after ServerHello. Alerts after that
hello stay opaque. Unknown alert descriptions retain their wire values
on a visible alert. These observations cannot authenticate a peer.

## Plaintext hello fields

Pass the contiguous Handshake bytes (four-byte handshake header followed
by the body) to [hello.read](hello.omg). Check status before inspecting
the result. A complete first message can precede another message in the
same input. All offsets are relative to the handshake header. For each
extension the reader returns its type and data range, including unknown
extensions. The cipher list starts at cipher_offset and contains ciphers
big-endian 16-bit suite numbers.

The decoder bounds session IDs to 32 bytes and accepts at most 64
distinct extension types and 64 ALPN identifiers. It recognizes one
host_name in the server_name list, counts opaque ALPN IDs, identifies
h2 and http/1.1, reads supported_versions, and distinguishes the fixed
HelloRetryRequest random. Structural checks do not establish peer
authentication, enforce all version-specific rules, interpret Encrypted
ClientHello, or infer selected protocols from legacy fields.

Run `make check-protocols/tls check-analysis/streams` for independent
length, duplicate extension and split-handshake examples.

## TLS 1.2 server Certificate

[certificate.read](certificate.omg) accepts the contiguous bytes starting
with the handshake type 11 after a compatible pair of hellos. Each
hello's `certificates12` flag reports whether its version and certificate
format allow this interpretation. The caller chooses direction and checks
record boundaries. See the [stream collector](../../analysis/streams/certificates.omg).

Check `status == OK` before using the result. The reader consumes the first
handshake only. `length` includes the four-byte header and each entry's
`offset` points to the first DER byte. SHORT retains the announced length
when available. OTHER means another handshake type. LIMIT covers more than
16 entries or more than 131,072 bytes including all handshake framing.
INVALID covers empty, inconsistent or malformed lists.

The [DER envelope reader](certificate_der.omg) checks definite minimal
lengths on outer sequences and expected field boundaries, including the
version tag and a positive integer serial number. `version` is the encoded
zero-based value. `serial_length` includes an initial sign octet when present.
Inner names, algorithms, validity times, extensions, keys and signatures
remain opaque. A successful read establishes no trust or peer identity.

For one-pass reporting, feed consecutive plaintext handshake fragments
to [certificate_list.feed](certificate_list.omg) with a zeroed Reader.
Use the same negotiated profile as above. This cursor checks only the
TLS framing of opaque entries using fixed counters. SHORT requires
more bytes. All other statuses are terminal. On OK, `length` is the
certificate_list vector size, including the three-byte length of each
entry. `leaf_length` excludes its prefix. No certificate data is retained.

## NSS key log files (SSLKEYLOGFILE)

[keylog.omg](keylog.omg) parses caller-supplied NSS key log text without
reading environment variables or files. Use `keylog.parse_line(line)` for one
record or `keylog.ingest(@mutable table, bytes)` to populate a bounded
`Table` (up to 64 entries, 64 secret bytes per entry, 512 bytes per line).

The parser accepts `CLIENT_RANDOM` (48-byte TLS 1.2 master secret) and the
TLS 1.3 / QUIC traffic and exporter secrets (`CLIENT_EARLY_TRAFFIC_SECRET`,
`CLIENT_HANDSHAKE_TRAFFIC_SECRET`, `SERVER_HANDSHAKE_TRAFFIC_SECRET`,
`CLIENT_TRAFFIC_SECRET_0`, `SERVER_TRAFFIC_SECRET_0`, `EXPORTER_SECRET`,
`EARLY_EXPORTER_SECRET`, with 32- or 48-byte secrets), plus unrecognized
labels as `Label::Other` (1–64 bytes). Blank lines and `#` comments are
skipped; malformed hex, bad random lengths, invalid secret widths, or
oversized lines fail closed with explicit status codes. Look up secrets by
label and 32-byte `client_random` with `keylog.lookup(@table, label, random)`.

## Record-protection framing

[protection.omg](protection.omg) provides pure (`reaches none`), formally
verified TLS 1.2 and TLS 1.3 record-protection framing without performing
cryptographic primitives or touching keys: AEAD cipher suite metadata
(`cipher_info` for TLS 1.3 AES-128/256-GCM and ChaCha20-Poly1305 and TLS 1.2
RSA/ECDHE AES-128/256-GCM and ChaCha20-Poly1305), RFC 8446 §7.1
`HkdfLabel` / single-block `HKDF-Expand-Label` builders, RFC 5246 §6.3
TLS 1.2 key-expansion seed/split helpers, per-record AEAD nonce and AAD
constructors, RFC 8446 §5.4 inner-plaintext unpadding, and decrypted
`EncryptedExtensions` ALPN extraction.

## Full X.509 ASN.1 DER certificate dissection

[x509.omg](x509.omg) provides a pure (`reaches none`), formally verified RFC
5280 ASN.1 DER certificate parser (`x509.parse(der, @mutable cert)`), strict
RFC 5280 §4.1.2.5 timestamp decoder (`x509.parse_rfc5280_time`), and
fail-closed validity-window gate (`x509.is_valid_at(@cert, now_unix)`). It
enforces strict minimal DER length encoding (rejecting indefinite lengths,
non-minimal long forms, negative serials, unknown versions, RFC 5280 §4.1.1.2
outer/inner `signatureAlgorithm` OID mismatches, and trailing bytes), resets
caller-provided `X509Cert` storage on entry, proves `not_before_unix <=
not_after_unix` whenever `has_valid_window` is true, and extracts zero-copy
spans for version, serial, `tbs_der`, `pubkey_bytes`, `signature_bytes`,
signature algorithm OID/classification, Issuer and Subject RDNs (`CN`, `O`,
`OU`, `C`, `L`, `ST`), UTCTime (1950–2049 pivot) and GeneralizedTime validity
windows, SubjectPublicKeyInfo (`key_alg`, `key_bits`, `spki_sha256`), full
certificate `cert_sha256`, and v3 extensions (Basic Constraints, Key Usage,
Extended Key Usage, Subject Alternative Names up to 32 DNS/IP/Email/URI
entries, SKI, and AKI). Observation and time-window decoding only: no
trust-store or signature verification is performed in `protocols/tls`.

## JA3, JA3S, JA4, and JA4S fingerprinting

[fingerprint.omg](fingerprint.omg) (backed by pure RFC 1321 [md5.omg](md5.omg)
for legacy JA3/JA3S and Omega's pure SHA-256 for JA4/JA4S) computes
`ja3_client`, `ja3s_server`, `ja4_client`, and `ja4s_server` directly from
plaintext handshake bytes (`reaches none`). It filters RFC 8701 GREASE values
across cipher suites, extensions, supported versions, and supported groups,
sorts JA4 cipher suites and filtered extensions (excluding SNI and ALPN) while
preserving wire-order signature algorithms and ServerHello extension order,
and supports `'t'` (TCP/TLS), `'q'` (QUIC), and `'d'` (DTLS) JA4 prefixes.



