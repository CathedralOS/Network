# UDP

Give `wire.omg` only the enclosing datagram payload after reassembly.
`decode` preserves both ports, the checksum field and the declared length
when eight bytes are available. SHORT indicates a truncated capture.
Lengths below eight are INVALID in this profile. IPv6 jumbograms are
outside the profile. The caller decides whether an IP length mismatch,
zero port or unrecognized peer is acceptable.

Pass the address pair to `verify_ipv4` or `verify_ipv6`. The status is
VALID, MISMATCH, ABSENT (IPv4 checksum field is zero) or UNVERIFIED
(incomplete or invalid input). A zero field over ordinary IPv6 is a
MISMATCH. A mismatch at an offloaded capture point alone cannot identify
the packet sent on the wire. For IPv6 routing headers use the final
destination.

Place the payload at byte eight in the exact output slice before calling
`encode_ipv4` or `encode_ipv6`. These functions write only the header,
compute the RFC 768 checksum including any odd tail and emit 0xffff for
computed zero. Failure leaves the slice untouched. The caller checks
its IP header, extension and link capacity separately.

Run `omega build --compare-tests --build-dir build/udp protocols/udp/build.omg`
from the repository root for both pseudoheaders, checksum omission and
negative zero, padding, malformed lengths, odd tails and truncation.
