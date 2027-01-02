# Sustained Memory-Pressure, High-Cardinality & Cryptographic Soak (`tests/soak/`)

Builds a 100% static zero-dependency ELF (`ldd` == `not a dynamic executable`,
zero OpenSSL/libquiche/libc) and exercises Network under strict 3 MiB Linux
stack limits (`ulimit -s 3072`, peak RSS ~9.25 MiB):

1. **High-Cardinality Dissector & Heuristic Soak (`soak_bench`):** dissects
   100,000 multi-protocol packets across 100,000 distinct flows via
   `analysis/packet` + `analysis/dissector` heuristics with zero heap growth.
2. **Fragment Reassembly Pressure (`soak_bench`):** completes 20,000 IPv6
   fragment pairs (40,000 fragments) through `stack/reassembly` with periodic
   timer advancement.
3. **Stateless SYN Flood Pressure (`soak_bench`):** generates, verifies, and
   rejects forged tokens for 50,000 RFC 4987 SipHash-2-4 SYN cookies.
4. **Out-of-Order TCP Stream Reassembly Soak (`soak_bench`):** reassembles
   20,000 scrambled 4-segment TCP flows (80,000 out-of-order segments) through
   `analysis/dissector/service_stream`, verifying contiguous hole-closing drains
   and bounded slot recycling.
5. **Pure-Omega TLS 1.3 AEAD & KeyUpdate Soak (`soak_bench`):** completes a full
   pure-Omega TLS 1.3 handshake (`TLS_CHACHA20_POLY1305_SHA256`) and seals +
   opens 10,000 × 1,024-byte application records (~10.24 MiB) across 20 RFC 8446
   §4.6.3 `KeyUpdate` secret ratchets with byte-for-byte verification.
6. **Pure-Omega QUIC v1 1-RTT KeyUpdate & Multi-Stream Soak (`soak_bench`):**
   completes a full pure-Omega RFC 9000/9001 QUIC v1 handshake (`AES-128-GCM`)
   and exchanges 1,000 bidirectional 512-byte 1-RTT `STREAM` transactions across
   20 RFC 9001 §6 `KeyUpdate` phase flips with `MAX_DATA` window sliding,
   periodic 1-RTT ACKs, and `retire_stream` slot recycling.
7. **Live Non-Seekable Pipe Streaming Soak (`stream-soak`):** streams 5,000
   PCAP packets through a POSIX FIFO directly into `tools/inspect` under a
   3 MiB stack and verifies exact 5,000-line JSONL delivery.

Run with `make -f tests/soak/Makefile check`.
