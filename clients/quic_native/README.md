# Pure-Omega RFC 9000 / RFC 9001 / RFC 9369 QUIC v1 & v2 (`network_quic_native`)

Pure, formally verified (`omega --check --verify`, `reaches none`) QUIC v1 and QUIC v2 packet protection, header protection, and integrated TLS 1.3 session engine with **zero `libquiche`**, **zero OpenSSL**, **zero ambient clock/RNG/I/O**, and **zero lookup tables**.

## Layout and caller route

1. [`../tls13/aes128_gcm.omg`](../tls13/aes128_gcm.omg) — shared constant-time, table-free FIPS 197 bitsliced AES-128 (Boyar-Peralta 115-gate S-box), RFC 9001 §5.4.3 AES-128-ECB header-protection masks, and NIST SP 800-38D AES-128-GCM (`seal`, `open`, and `open_preserving` with an erased zero-plaintext-release witness) powered by `{crypto_native}/aead/ghash.omg` and `{network_tls13}/sha256.omg::ct_eq16`.
2. [`crypto_engine.omg`](crypto_engine.omg) — RFC 9001 §5.1/§5.2/§5.4/§6 & RFC 9369 key derivation (`derive_initial_secrets`, `derive_packet_keys`, `derive_next_app_secret`), header-protection masks (AES-128-ECB and ChaCha20), and formally verified `protect_long_packet`, `protect_short_packet`, `unprotect_long_packet` (supporting coalesced UDP datagrams), and `unprotect_short_packet`.
3. [`session.omg`](session.omg) — `QuicSession` client & server state machine integrating [`stack/quic/transport.omg`](../../stack/quic/transport.omg), `crypto_engine.omg`, `{network_tls13}`, `{network_tls_records}/x509.omg`, and `{crypto_native}/curve25519/ed25519.omg`:
   - Client Initial padded to 1,200 bytes (RFC 9000 §14.1) carrying raw TLS 1.3 `ClientHello` offering both `TLS_AES_128_GCM_SHA256 (0x1301)` and `TLS_CHACHA20_POLY1305_SHA256 (0x1303)` + RFC 9001 §8.2 `quic_transport_parameters (0x0039)` (including `initial_max_streams_uni` for HTTP/3 peers) inside `CRYPTO` frames.
   - Multi-datagram and coalesced `[Initial || Handshake || 1-RTT]` client receiver (`client_feed_datagram`) with 4 KiB bitmapped Handshake `CRYPTO` stream reassembly and variable-length peer CID (`0..20` bytes).
   - Server coalesced `[Initial || Handshake]` respecting RFC 9000 §8.1 3× anti-amplification, Ed25519 X.509 leaf certificate + RFC 8446 §4.4.3 `CertificateVerify`, and `Server Finished`.
   - Six machine-checked `QuicSession` data invariants enforcing non-bypassable authenticated AEAD suite selection (`CIPHER_AES128_GCM` or `CIPHER_CHACHA20_POLY1305`), Ed25519 CA pin, SAN DNS, explicit-UTC RFC 5280 validity window, `CertificateVerify`, and valid 1-RTT TX/RX keys before `STATE_ESTABLISHED`.
   - 1-RTT `HANDSHAKE_DONE`, bidirectional encrypted `STREAM` frames, explicit `send_ack_packet`, and `CONNECTION_CLOSE`.
4. [`tests.omg`](tests.omg) — Native + Psi (`--compare-tests`, 7/7) test suite covering FIPS 197 AES-128, NIST SP 800-38D AES-128-GCM, RFC 9001 Appendix A.1 & A.5 exact byte vectors, full QUIC v1 and QUIC v2 handshakes, split-datagram `client_feed_datagram` + `send_ack_packet`, and adversarial CA/UTC/AEAD/sizing refusals.

## Verification

- Pure Native + Psi suite: `omega build --compare-tests --build-dir build/clients_quic_native clients/quic_native/build.omg`
- 6-target formal verification: `make -f tests/cross_target/Makefile check`
- Static zero-`libquiche`/zero-OpenSSL live `127.0.0.1` UDP self-test + live external `aioquic` HTTP/3 server interop + independent TShark decryption: `make -f tests/native_quic/Makefile check`
