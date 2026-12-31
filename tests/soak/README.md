# Sustained Memory-Pressure & Streaming Soak (`tests/soak/`)

Exercises Network under strict 3 MiB Linux stack limits (`ulimit -s 3072`):

1. **High-Cardinality Dissector & Heuristic Soak (`soak_bench`):** dissects
   100,000 multi-protocol packets across 10,000 distinct flows via
   `analysis/packet` + `analysis/dissector` heuristics with zero heap growth.
2. **Fragment Reassembly Pressure (`soak_bench`):** completes 20,000 IPv4
   fragment pairs (40,000 fragments) through `stack/reassembly` with periodic
   timer advancement.
3. **Stateless SYN Flood Pressure (`soak_bench`):** generates, verifies, and
   rejects forged tokens for 50,000 RFC 4987 SipHash-2-4 SYN cookies.
4. **Live Non-Seekable Pipe Streaming Soak (`stream-soak`):** streams 5,000
   PCAP packets through a POSIX pipe directly into `tools/inspect - --stream
   --jsonl` under a 3 MiB stack and verifies exact 5,000-line JSONL delivery.

Run with `make -f tests/soak/Makefile check`.
