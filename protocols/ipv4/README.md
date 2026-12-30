# IPv4

`wire.omg` decodes the RFC 791 header at the beginning of a slice.
Header length, total length and fragment offset are in bytes. Addresses
are numeric big-endian u32 values. The view retains TTL, protocol,
traffic class, flags and identification. Options are opaque bytes between
offset 20 and header_length, covered by the checksum.

OK describes a complete, structurally usable packet. Check checksum_valid
separately before accepting it. Do not dispatch a fragmented payload until
reassembly. SHORT with a captured fixed header retains declared lengths.
Checksum validity is meaningful only when the full header is present and
structurally valid. INVALID includes contradictory lengths, bad version,
reserved flags and impossible fragment coordinates or alignment. Never
include trailing Ethernet padding in the IP payload slice.

`encode_header` emits the canonical unfragmented 20-byte header with a
fresh checksum and the supplied payload length. It returns zero without
mutation for insufficient header space, oversized payloads or fragment
requests. The caller supplies the payload separately.

Run `omega build --compare-tests --build-dir build/ipv4 protocols/ipv4/build.omg`
from the repository root for known checksum bytes, truncation, invalid
header fields, options, fragments, padding and capacity refusal.
