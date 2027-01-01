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
3. **Live OpenSSL 3 DTLS 1.2 `-use_srtp` & RFC 5705 `EXTRACTOR-dtls_srtp`:**
   Runs live `openssl s_server -dtls1_2` and `openssl s_client -dtls1_2` across
   both `SRTP_AEAD_AES_128_GCM` (`0x0007`, 56-byte exporter -> 16B keys / 12B
   salts) and `SRTP_AEAD_AES_256_GCM` (`0x0008`, 88-byte exporter -> 32B keys /
   12B salts). Extracts the actual wire `use_srtp` (`0x000e`) extension payloads
   from DTLS ClientHello and ServerHello, verifies `parse_use_srtp_ext` /
   `write_use_srtp_ext` round-trip, `slice_srtp_keys` byte-for-byte agreement
   with RFC 5764 §4.2, truncated/unknown-profile refusals, and RFC 5764 §5.1.2 /
   RFC 7983 `demux_datagram` classification across captured STUN, DTLS, and RTP
   datagrams.
4. **Independent TShark Verification:**
   Writes every live UDP datagram to a PCAP and verifies `stun.att.error.class
   == 4 && stun.att.error == 87`, `stun.att.type == 0x0025` (`USE-CANDIDATE`),
   and `dtls.use_srtp.protection_profile` (`0x0007` and `0x0008`).
