# Passive QUIC

The [UDP adapter](../dissector/) selects UDP port 443 with a long header
and version 1, 2 or zero. This heuristic tolerates a clear fixed bit
(RFC 9287). The [wire reader](../../protocols/quic/) is independent of
ports. A signature is not a grant or proof of the protocol.

| IDs | Wire observations |
| --- | --- |
| 340–341 | Version and fixed bit |
| 342–343 | Raw v1 and v2 long-header type bits in separate fields |
| 344–345 | Destination and source connection ID lengths |
| 346–348 | Initial token length, transmitted Length and packet extent |
| 349–350 | Retry token size and offered versions |

UDP carries at most one QUIC layer here. Its header span covers the first
clear prefix. The layer covers the datagram. Additional long headers
contribute repeated fields in wire order. The derived packet extent points
to the encoded Length bytes. The Retry size points to the token bytes.
No token values, packet numbers, credentials or payloads are exported by
these fields. Packet captures themselves can contain sensitive information.

Stop at the first short header. It has no invariant packet length and its
connection ID length depends on session state. A mixed datagram reports
unsupported and preserves earlier evidence. A standalone short header does
not trigger this decoder. The contract limits evidence to 16 fields and
the walker attempts up to eight packets. Exhaustion reports limit.

Run `make check-analysis/quic` and [the independent comparison](../../tests/differential/#quic-long-headers).
