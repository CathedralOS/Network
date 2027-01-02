# Userspace TCP + TLS 1.3 + HTTP/1.1 & HTTP/2 (`tests/stack_https`)

Pure-Omega (`reaches none`) end-to-end verification wiring three independent
Network layers together with zero host I/O, zero `ForeignCodeExecution`, zero
OpenSSL, zero `libsoup`, and zero `libc`:

- **Transport (L4):** [stack/endpoints/tcp_window/scalable.omg](../../stack/endpoints/tcp_window/scalable.omg)
  (RFC 7323 Window Scaling, RFC 3168 ECN, RFC 6675 SACK loss recovery, RFC 9438 CUBIC)
- **Security (L6):** [clients/tls13/handshake.omg](../../clients/tls13/handshake.omg)
  (RFC 8446 TLS 1.3 X25519 + Ed25519 X.509 CA/SAN/UTC validity + `CertificateVerify`
  + `ALPN` + `KeyUpdate` + `close_notify`)
- **Application (L7):** [clients/http/streaming.omg](../../clients/http/streaming.omg),
  [clients/http/server.omg](../../clients/http/server.omg), and
  [clients/http/http2/](../../clients/http/http2/)

## Verification

```bash
make -f tests/stack_https/Makefile check
```

Runs:
1. `omega --check --verify` and `omega build --compare-tests` (Native + Psi
   agreement) on all five pure tests (`test_userspace_tcp_https11_loss_sack_key_update`
   with a 2,900-byte POST across 6 TCP segments, mid-record segment drop,
   single-RTT RFC 6675 SACK repair with zero RTO retries, ECN `CE -> ECE -> CWR`,
   and TLS 1.3 `KeyUpdate`; `test_userspace_tcp_https2_client_server` over
   `ALPN h2`; `test_userspace_tcp_mitm_ciphertext_tamper` flipping 1 bit of TLS
   ciphertext with a recomputed valid TCP checksum; `test_userspace_tcp_ca_and_utc_refusals`;
   and `test_userspace_tcp_san_refusal`).
2. Builds `guest_bin/stack_https_guest` (`R E` `0x0a49d0` = 674,256 B / 165
   4 KiB pages) and verifies `ldd` reports `not a dynamic executable`,
   `readelf -lW` reports `0x000000` bytes in the `RW` segment (zero `.data`
   and zero `.bss`, satisfying Cathedral's relocation-free zero-BSS guest
   image constraint in [examples/cathedral/tls.md](../../examples/cathedral/tls.md)),
   and executes under `ulimit -s 3072`.
