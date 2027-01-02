# Pure-Omega TLS 1.3 (`clients/tls13`)

A 100% pure-Omega (`reaches none`), formally verified RFC 8446 TLS 1.3 client
and server state machine implementing all three mandatory/recommended RFC 8446
§B.4 AEAD cipher suites — `TLS_AES_128_GCM_SHA256 (0x1301)`,
`TLS_AES_256_GCM_SHA384 (0x1302)`, and `TLS_CHACHA20_POLY1305_SHA256 (0x1303)`
— with `X25519 (0x001d)`, `secp256r1 / NIST P-256 (0x0017)`,
`secp384r1 / NIST P-384 (0x0018)`, and RFC 10024 `X25519MLKEM768 (0x11ec)` key
exchange plus `Ed25519 (0x0807)`, `ecdsa_secp256r1_sha256 (0x0403)`,
`ecdsa_secp384r1_sha384 (0x0503)`, and RSASSA-PSS (`0x0804`/`0x0805`, RSA
2048..4096-bit) X.509 certificate chains and `CertificateVerify`: zero OpenSSL,
zero ambient clock, zero ambient RNG, zero lookup tables, suitable for both
hosted applications and CathedralOS guests:

- [sha256.omg](sha256.omg): FIPS 180-4 SHA-256 (incremental transcript
  hasher), RFC 2104 HMAC-SHA-256, RFC 5869 HKDF-SHA-256, RFC 8446 §7.1
  `HKDF-Expand-Label` / `Derive-Secret`, constant-time `ct_eq16`/`ct_eq32`,
  AES-128/ChaCha20 traffic key derivation, and RFC 8446 §7.2 `KeyUpdate` secret
  ratcheting.
- [sha384.omg](sha384.omg): FIPS 180-4 SHA-384 (copyable incremental transcript
  hasher), RFC 2104 HMAC-SHA-384, RFC 5869 HKDF-SHA-384, 48-byte RFC 8446 §7.1
  key schedule & `KeyUpdate` ratcheting for `TLS_AES_256_GCM_SHA384 (0x1302)`,
  and constant-time `ct_eq48`.
- [aes128_gcm.omg](aes128_gcm.omg): constant-time, table-free FIPS 197
  bitsliced AES-128 (Boyar-Peralta 115-gate S-box), RFC 9001 §5.4.3 AES-128-ECB
  header-protection masks (reused by `clients/quic_native`), and NIST SP
  800-38D AES-128-GCM (`seal`, `open`, `open_preserving`, `open_preserving_tls`
  with erased zero-plaintext-release witnesses) powered by
  `{crypto_native}/aead/ghash.omg` and `sha256.omg::ct_eq16`.
- [aes256_gcm.omg](aes256_gcm.omg): constant-time, table-free NIST SP 800-38D
  AES-256-GCM powered directly by `{crypto_native}/aead/aes256.omg`,
  `{crypto_native}/aead/ghash.omg`, and `sha256.omg::ct_eq16`, with an erased
  zero-plaintext-release witness (`open_preserving_tls`).
- [chacha20_poly1305.omg](chacha20_poly1305.omg): RFC 8439 ChaCha20-Poly1305
  AEAD with 5×26-bit Poly1305 limbs and zero plaintext release before
  constant-time 16-byte tag verification.
- [x25519.omg](x25519.omg): RFC 7748 X25519 constant-time Montgomery ladder
  over $\mathbb{F}_{2^{255}-19}$ with mandatory all-zero shared secret
  rejection (`is_all_zero32`).
- [record.omg](record.omg): RFC 8446 §5.2 record encryption/decryption across
  ChaCha20-Poly1305, AES-128-GCM, and AES-256-GCM with monotonic sequence
  counter, `iv XOR seq_be64` nonce construction, 5-byte AAD, erased
  zero-plaintext-release witness, and inner content-type/padding parsing.
- [handshake.omg](handshake.omg): RFC 8446 & RFC 10024 client (`client_begin`,
  `client_begin_with_cipher`, `client_begin_p256`, `client_begin_p384`,
  `client_begin_dual_ecdh`, `client_begin_with_pq_share`,
  `client_inspect_server_hello_pq`, `client_commit_server_hello_pq`,
  `client_set_trusted_ca_ed25519`, `client_set_trusted_ca_p256`,
  `client_set_trusted_ca_p384`, `client_set_trusted_ca_rsa`,
  `client_set_utc_time`, `client_step`) and server
  (`server_accept_client_hello`, `server_accept_client_hello_with_pq`,
  `server_accept_client_hello_ed25519`,
  `server_accept_client_hello_ed25519_with_pq`,
  `server_accept_client_hello_p256`, `server_accept_client_hello_p384`,
  `server_inspect_client_hello_pq`, `server_step`) handshake & application-data
  machines backed by `{crypto_native}/curve25519/ed25519.omg`,
  `{crypto_native}/p256/{ecdh,ecdsa,point}.omg`,
  `{crypto_native}/p384/{ecdh,ecdsa,point}.omg`, and
  `{crypto_native}/rsa/verify.omg`, proving an eight-clause `Connection` data
  invariant: non-bypassable authenticated AEAD cipher-suite selection
  (`0x1301`/`0x1302`/`0x1303`), typed trusted CA (`KEY_KIND_ED25519`, validated
  on-curve `KEY_KIND_P256` or `KEY_KIND_P384`, or validated 2048..4096-bit
  `KEY_KIND_RSA`), X.509 Ed25519, ECDSA-with-SHA256 P-256, ECDSA-with-SHA384
  P-384, or RSA PKCS#1 v1.5 (`sha256WithRSAEncryption` /
  `sha384WithRSAEncryption`) CA chain (1-cert and 2-cert intermediate with
  `cA=TRUE`, uncompressed 65B/97B or compressed 33B/49B SEC 1 EC SPKI, and
  mixed-algorithm chains), SAN DNS, explicit-UTC RFC 5280 §6.1.3(a)(2)
  validity-window verification via
  [protocols/tls/x509.omg](../../protocols/tls/x509.omg), RFC 8446 §4.4.3
  Ed25519 (`0x0807`), ECDSA P-256 (`0x0403`, strict minimal DER), ECDSA P-384
  (`0x0503`, strict minimal DER), and RSASSA-PSS (`0x0804`/`0x0805`)
  `CertificateVerify` signature verification strictly bound to the leaf public
  key kind over 32B SHA-256 or 48B SHA-384 transcript hashes, RFC 8446 §4.1.3
  downgrade sentinel refusal, RFC 10024 `X25519MLKEM768` (`0x11EC`) strict
  non-downgrade (`ERR_PQ_DOWNGRADE`), off-curve/unoffered group refusal, zero
  plaintext release before `STATE_ESTABLISHED`, `KeyUpdate`, and
  `close_notify`.
- [../tls13_hybrid/hybrid.omg](../tls13_hybrid/README.md): sibling package
  (`network_tls13_hybrid`, `reaches none`) wiring
  `{crypto_native}/pq/x25519_mlkem768.omg` and `{crypto_native}/wipe.omg` (FIPS
  203 §7.2/§7.3 validation, linear `DecapsulationKey`, and observable
  2,432-byte secret wiping on exit from `STATE_WAIT_SH`).

Run `make check-clients/tls13` for 12/12 Native+Psi tests and
`make -f tests/native_tls13/Makefile check` for 17 native Ed25519 +
`X25519MLKEM768` + NIST P-256 + NIST P-384 `--selftest` cases and 33 live
OpenSSL 3 & `nginx` interoperability cases (auto-negotiation and pinned
handshakes across all 3 RFC 8446 cipher suites `TLS_AES_128_GCM_SHA256`,
`TLS_AES_256_GCM_SHA384`, and `TLS_CHACHA20_POLY1305_SHA256`, `X25519`,
`secp256r1` (`-groups P-256`), `secp384r1` (`-groups P-384`), 1-RTT dual-ECDH,
dual-keyshare RFC 10024 `ClientHello` fallback, Ed25519, 2-cert ECDSA P-256,
2-cert ECDSA P-384, 2-cert RSA-2048 (`0x0804`), and 2-cert RSA-4096 (`0x0805`)
root→intermediate→leaf chains, live `nginx` HTTPS over X25519, `prime256v1`,
`secp384r1`, and RSA-2048, untrusted CA refusal, expired `UTCTime` refusal, and
future `GeneralizedTime` refusal) with ELF `ldd` zero-OpenSSL static-binary
verification.
