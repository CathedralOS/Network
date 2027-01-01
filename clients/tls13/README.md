# Pure-Omega TLS 1.3 (`clients/tls13`)

A 100% pure-Omega (`reaches none`), formally verified RFC 8446 TLS 1.3 client
and server state machine implementing `TLS_CHACHA20_POLY1305_SHA256 (0x1303)`
with `X25519 (0x001d)` key exchange — zero OpenSSL, zero ambient clock, zero
ambient RNG, suitable for both hosted applications and CathedralOS guests:

- [sha256.omg](sha256.omg): FIPS 180-4 SHA-256 (incremental transcript
  hasher), RFC 2104 HMAC-SHA-256, RFC 5869 HKDF-SHA-256, RFC 8446 §7.1
  `HKDF-Expand-Label` / `Derive-Secret`, constant-time `ct_eq`, and RFC 8446
  §7.2 `KeyUpdate` secret ratcheting.
- [chacha20_poly1305.omg](chacha20_poly1305.omg): RFC 8439 ChaCha20-Poly1305
  AEAD with 5×26-bit Poly1305 limbs and zero plaintext release before
  constant-time 16-byte tag verification.
- [x25519.omg](x25519.omg): RFC 7748 X25519 constant-time Montgomery ladder
  over $\mathbb{F}_{2^{255}-19}$ with mandatory all-zero shared secret
  rejection (`is_all_zero32`).
- [record.omg](record.omg): RFC 8446 §5.2 record encryption/decryption with
  monotonic sequence counter, `iv XOR seq_be64` nonce construction, 5-byte AAD,
  and inner content-type/padding parsing.
- [handshake.omg](handshake.omg): RFC 8446 client (`client_begin`,
  `client_set_trusted_ca_ed25519`, `client_set_utc_time`, `client_step`) and
  server (`server_accept_client_hello`, `server_accept_client_hello_ed25519`,
  `server_step`) handshake & application-data machines backed by
  `{crypto_native}/curve25519/ed25519.omg`, proving non-bypassable trusted CA,
  X.509 Ed25519 CA chain (1-cert and 2-cert intermediate with `cA=TRUE`), SAN
  DNS, and explicit-UTC RFC 5280 §6.1.3(a)(2) validity-window verification via
  [protocols/tls/x509.omg](../../protocols/tls/x509.omg), RFC 8446 §4.4.3
  Ed25519 `CertificateVerify` signature verification, RFC 8446 §4.1.3 downgrade
  sentinel refusal, zero plaintext release before `STATE_ESTABLISHED`,
  `KeyUpdate`, and `close_notify`.

Run `make check-clients/tls13` for Native+Psi tests and
`make -f tests/native_tls13/Makefile check` for live OpenSSL 3 interoperability
(trusted Ed25519 CA handshake, untrusted CA refusal, expired `UTCTime` refusal,
and future `GeneralizedTime` refusal) with ELF `ldd` zero-OpenSSL verification.
