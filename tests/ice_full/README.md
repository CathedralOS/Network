# Live Full-ICE & DTLS-SRTP Peer Interoperability

Run `make -f tests/ice_full/Makefile check` from the repository root (requires
`python3-aioice`, `openssl`, and `tshark`). All traffic binds only loopback
(`127.0.0.1` and `127.0.0.2`).

## Scenarios

1. **Full-ICE Role Conflict — Omega wins controlling (`487 Role Conflict`):**
   Both [main.omg](main.omg) (`clients/ice/agent.omg`) and unmodified `aioice`
   start as controlling agents with two loopback host candidates each (4 sorted
   pairs). Omega has the higher tie-breaker, replies with signed STUN `487 Role
   Conflict` (`protocols/stun/wire.omg::error_response`), `aioice` switches to
   controlled, Omega nominates pair 0 with `USE-CANDIDATE`, exchanges
   bidirectional media datagrams, and completes an RFC 7675 consent refresh.
2. **Full-ICE Role Conflict — `aioice` wins controlling (Omega switches role):**
   Both start controlling with `aioice` holding the higher tie-breaker. Omega
   receives `aioice`'s signed `487 Role Conflict`, calls
   `clients/ice/agent.omg::switch_role`, honors `aioice`'s `USE-CANDIDATE`
   nomination, exchanges bidirectional media datagrams, and refreshes consent.
3. **Live OpenSSL 3 DTLS 1.2 `-use_srtp`, RFC 5705 `EXTRACTOR-dtls_srtp` & RFC 7714 SRTP/SRTCP AEAD-AES-GCM:**
   Runs live `openssl s_server -dtls1_2` and `openssl s_client -dtls1_2` across
   both `SRTP_AEAD_AES_128_GCM` (`0x0007`, 56-byte exporter -> 16B keys / 12B
   salts) and `SRTP_AEAD_AES_256_GCM` (`0x0008`, 88-byte exporter -> 32B keys /
   12B salts). Extracts the actual wire `use_srtp` (`0x000e`) extension payloads
   from DTLS ClientHello and ServerHello, verifies `parse_use_srtp_ext` /
   `write_use_srtp_ext` round-trip, `slice_srtp_keys` byte-for-byte agreement
   with RFC 5764 §4.2, truncated/unknown-profile refusals, RFC 5764 §5.1.2 /
   RFC 7983 `demux_datagram`, and feeds the live exported keying material into
   `clients/ice/srtp.omg` (`derive_session_keys`, `protect_rtp`/`unprotect_rtp`,
   `protect_rtcp`/`unprotect_rtcp`, 1-bit tamper `AUTH_FAILED` refusal, replay
   `REPLAY` refusal, and `clear_context`), asserting exact byte-for-byte match
   against independent Python `cryptography` RFC 3711 KDF + AES-GCM reference
   encryption and decryption for both suites.
4. **Independent TShark Verification:**
   Writes every live UDP datagram (including the encrypted SRTP and SRTCP media
   packets) to a PCAP and verifies `stun.att.error.class == 4 && stun.att.error
   == 87`, `stun.att.type == 0x0025` (`USE-CANDIDATE`), and
   `dtls.use_srtp.protection_profile` (`0x0007` and `0x0008`).
