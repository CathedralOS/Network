# Full ICE (RFC 8445) & DTLS-SRTP (RFC 5764)

Pure (`reaches none`) peer-connectivity state machines extending
[clients/ice_lite](../ice_lite/):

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

Run `make check-clients/ice` for Native+Psi unit tests and
`make -f tests/ice_full/Makefile check` for live multi-peer `aioice`, OpenSSL 3
DTLS-SRTP, and TShark interoperability verification.
