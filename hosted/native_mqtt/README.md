# Native MQTT over TLS 1.3 (pure Omega, zero OpenSSL)

`hosted/native_mqtt` drives MQTT 3.1.1 (`run`) and MQTT 5.0 (`run5`) sessions
directly over Network's pure-Omega TLS 1.3 channel
([`tls13_channel.omg`](../native_https/tls13_channel.omg)) and pure MQTT state
machine ([`clients/mqtt/session.omg`](../../clients/mqtt/session.omg)).

## Security and capability boundaries

- **Zero FFI, zero OpenSSL, zero `libc`:** [`build.omg`](build.omg) declares
  no `ForeignCodeExecution` and no `FilesystemContentRead`. Executables linked
  against this package compile to 100% static ELFs (`ldd` reports
  `not a dynamic executable`).
- **Explicit trust & time:** Callers supply an explicit
  `|channel|::SecurityPolicy` carrying a `TrustAnchor` (Ed25519, ECDSA P-256,
  ECDSA P-384, or RSA 2048..4096), optional explicit UTC validity timestamp,
  cipher suite preference, and explicit handshake entropy.
- **Grant isolation:** `grant` must exactly match the authenticated TLS SNI
  `server` before any socket is opened, and `clients/mqtt/session.omg` enforces
  the subscription and publication topic grants on every frame.

## Route from caller to helpers

1. Caller invokes `run` (MQTT 3.1.1) or `run5` (MQTT 5.0) in
   [`client.omg`](client.omg) with an `Application<State>` implementation
   (`reaches none`).
2. `start_session` validates timeouts, QoS, grant/server equality, trust anchor
   kind, and builds the initial `CONNECT` packet via `clients/mqtt/session.omg`.
3. `connect` dials the preapproved numeric `Candidate` via
   [`hosted/racing/dial.omg`](../racing/dial.omg).
4. `exchange` runs the pure-Omega TLS 1.3 handshake, encrypted MQTT conversation
   (`step` -> `drain` -> `command`/`accept`), and TLS `close_notify` via
   `tls13_channel::run_conversation`, then closes the socket flow.

## Verification

```bash
make -f tests/native_mqtt/Makefile check
make -f tests/native_mqtt/Makefile trace
```
