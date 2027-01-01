# Full ICE (RFC 8445) & DTLS-SRTP / AEAD-AES-GCM (RFC 5764 / RFC 7714)

Pure (`reaches none`) peer-connectivity and encrypted media state machines
extending [clients/ice_lite](../ice_lite/):

- [agent.omg](agent.omg): RFC 8445 Full ICE agent with machine-checked formal
  contracts covering 31-bit candidate priority (§5.1.2.1), pair priority
  (§6.1.2.3), exhaustive 5-way controlling/controlled role conflict detection
  (`487 Role Conflict` vs `switch_role`, §7.3.1.1), bounded sorted check lists
  (`pair_count <= 32`, `FROZEN -> WAITING -> IN_PROGRESS -> SUCCEEDED |
  FAILED`), triggered checks, guarded nomination (cannot nominate non-SUCCEEDED
  pairs), and monotonic RFC 7675 consent freshness (`refresh_consent`,
  fail-closed `consent_expired`).
- [dtls_srtp.omg](dtls_srtp.omg): RFC 5764 `use_srtp` (`0x000e`) extension
  encoder/decoder (`SRTP_AES128_CM_HMAC_SHA1_80/32`, `SRTP_AEAD_AES_128_GCM`,
  `SRTP_AEAD_AES_256_GCM`), §4.2 keying material slicer with fail-closed zeroed
  lengths on refusal, and RFC 5764 §5.1.2 / RFC 7983 first-byte STUN/DTLS/RTP
  multiplexing (`demux_datagram`).
- [srtp.omg](srtp.omg): RFC 7714 SRTP & SRTCP AEAD-AES-128-GCM / AEAD-AES-256-GCM
  engine backed by `clients/tls13` AES-GCM and `{crypto_native}/aead/aes256.omg`,
  implementing RFC 3711 §4.3.1 / RFC 6188 AES-CM session key derivation
  (`derive_session_keys`), RFC 3550 RTP header parsing (`rtp_header_length` with
  CSRC and header extensions), RFC 3711 §3.3.1 / Appendix A 48-bit packet index
  estimation (`estimate_packet_index`), proved monotonic 64-bit sliding
  anti-replay window (`replay_check`, `replay_commit`), `protect_rtp` /
  `unprotect_rtp`, `protect_rtcp` / `unprotect_rtcp` (`E=1` encrypted and `E=0`
  authenticated-only), §13.1 lifetime ceilings (`MAX_SRTP_INDEX` /
  `MAX_SRTCP_INDEX`), and key zeroization (`clear_context`). `unprotect_rtp` and
  `unprotect_rtcp` prove commit-after-authentication non-mutation of the replay
  window on every refusal (`AUTH_FAILED`, `REPLAY`, `INVALID`).

Run `make check-clients/ice` for Native+Psi unit tests (including official
RFC 7714 §16.1.1 / §16.1.2 vectors) and `make -f tests/ice_full/Makefile check`
for live multi-peer `aioice`, OpenSSL 3 DTLS-SRTP, RFC 7714 SRTP/SRTCP
differential verification, and TShark checks.
