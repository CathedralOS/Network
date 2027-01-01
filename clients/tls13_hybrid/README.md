# Native TLS 1.3 Post-Quantum Hybrid Key Exchange (`X25519MLKEM768`)

Pure-Omega (`reaches none`) RFC 10024 `X25519MLKEM768` (`0x11EC`) post-quantum hybrid key exchange layer built on top of [`clients/tls13`](../tls13/README.md) and [`Cryptography/native/pq/x25519_mlkem768.omg`](../../../Cryptography/native/pq/x25519_mlkem768.omg).

## Entry File & Route

- [`hybrid.omg`](hybrid.omg) — `HybridClient`, `client_begin_hybrid`, `client_step_hybrid`, `wipe_pq_secret`, `server_accept_client_hello_hybrid`, `server_accept_client_hello_ed25519_hybrid`.
- [`build.omg`](build.omg) — package recipe (`network_tls13_hybrid`, `reaches none`).

## Layout and Verification

[`clients/tls13`](../tls13/README.md) keeps the core RFC 8446 / RFC 10024 wire framing and proved state machine focused on classical TLS 1.3 + hybrid key schedule support, while this sibling package layers the FIPS 203 ML-KEM-768 + RFC 7748 X25519 hybrid KEM, linear `DecapsulationKey` handle, and observable `wipe::wipe` secret erasure on top.

With [`CathedralOS/Omega#30881`](https://github.com/CathedralOS/Omega/issues/30881) resolved on Omega `6a802882`, `clients/tls13_hybrid` is verified via `omega build --compare-tests --build-dir build/clients_tls13_hybrid clients/tls13_hybrid/build.omg` (1/1 Native+Psi inside `make verify`), `omega --check --verify` across all six hosted targets, and end-to-end in [`tests/native_tls13`](../../tests/native_tls13/Makefile) (static zero-OpenSSL ELF, selftest cases 7–10, and live dual-keyshare fallback against `openssl s_server -tls1_3`).
