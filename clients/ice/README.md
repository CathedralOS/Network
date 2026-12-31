# Full ICE (RFC 8445) & DTLS-SRTP (RFC 5764)

Pure (`reaches none`) peer-connectivity state machines extending
[clients/ice_lite](../ice_lite/):

- [agent.omg](agent.omg): RFC 8445 Full ICE agent implementing candidate
  priority (§5.1.2.1), pair priority (§6.1.2.3), controlling/controlled role
  conflict detection (`487 Role Conflict` vs role switch, §7.3.1.1), bounded
  sorted check lists (`FROZEN -> WAITING -> IN_PROGRESS -> SUCCEEDED | FAILED`),
  triggered checks, nomination, and RFC 7675 consent freshness timers.
- [dtls_srtp.omg](dtls_srtp.omg): RFC 5764 `use_srtp` (`0x000e`) extension
  encoder/decoder (`SRTP_AES128_CM_HMAC_SHA1_80/32`, `SRTP_AEAD_AES_128_GCM`,
  `SRTP_AEAD_AES_256_GCM`) and §4.2 keying material slicer into client/server
  write keys and salts.

Run `make check-clients/ice` from the repository root.
