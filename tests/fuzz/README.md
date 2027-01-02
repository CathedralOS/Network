# Adversarial Fuzz and Corpus Replay (`tests/fuzz/`)

Pure (`reaches none`) deterministic fuzz and adversarial corpus-replay harness
verifying zero traps, zero out-of-bounds accesses, bounded termination, and
Native/Psi agreement across Network's wire parsers, dissectors, and state
machines:

- `test_fuzz_wire_packets_and_tunnels`: exercises `analysis/packet` (Ethernet,
  Raw IP, Radiotap, SLL2), DNS compression-pointer loops, `analysis/capture/pcap`
  and `pcapng`, all `protocols/tunnel` codecs (MPLS, GRE, VXLAN, Geneve,
  WireGuard, IKEv2, DHCPv6, LLDP, BGP, Radiotap), and `protocols/url`.
- `test_fuzz_l7_codecs_and_dissectors`: exercises `protocols/tls/x509` (including
  nested ASN.1 DER sequence bombs), `protocols/quic` (`wire`, `protection`,
  `frames`), `protocols/http2`, `protocols/http3/qpack_dynamic`,
  `protocols/websocket/server`, `protocols/app_wire` (gRPC, Protobuf, PostgreSQL,
  MySQL, SMB2, RTP, RTCP, SIP, DTLS), `clients/socks5`, `analysis/dissector`
  heuristics, `analysis/query/display`, and `analysis/query/regex` (including
  ReDoS patterns).
- `test_fuzz_reassembly_and_stack_state_machines`: exercises HTTP/1.1 smuggling
  refusals (`CL+TE`, duplicate `CL`, missing `Host`), `stack/reassembly`
  overlapping/fragment-flood pressure, and `stack/sockets/syn_cookie` forgery
  and bucket-expiry refusals.
- `test_fuzz_protocol_parsers_and_h2_server`: exercises `protocols/dns` (wire
  messages & compressed names), `protocols/mqtt`, `protocols/sse`,
  `protocols/stun`, `clients/http/tunnel` (including CONNECT response smuggling
  refusal), `clients/ice` (RFC 5764 demux, `use_srtp` extension, RFC 7714
  SRTP/SRTCP AEAD-GCM commit-after-auth replay-window preservation),
  `clients/dhcpv6` (including monotonic clock-regression refusal), and
  `clients/http/http2/server` (post-preface frame & HPACK mutations).
- `test_fuzz_tls13_and_scalable_tcp`: exercises pure-Omega `clients/tls13`
  (client & server handshake/record parsers with TLS 1.2 record framing, proving
  zero plaintext release before auth and fail-closed server refusal) and
  `stack/endpoints/tcp_window/scalable` (active & passive High-BDP TCP segment
  fuzzing over 4 KiB caller-sized rings).
- `test_fuzz_quic_v1_client_and_server`: exercises pure-Omega
  `clients/quic_native` (client & server datagram and crafted RFC 9000 v1
  Initial long-header fuzzing, proving bounded flight output and fail-closed
  Initial header/AEAD rejection).

Run with `make check-tests/fuzz` (`omega build --compare-tests`).
