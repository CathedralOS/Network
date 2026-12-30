# ICMP for IPv4 and IPv6

Pass the complete reassembled IP upper-layer payload and, for IPv6, the
source and final destination. The enclosing length matters because ICMP
has no message-length field. Never infer checksum failure from a partial
capture. Check checksum_valid separately from status. Pass a slice with
the echo payload already present at offset eight to either echo writer.

The RFC 792 and RFC 4443 profile decodes echo requests and replies,
including identifier and sequence, and exposes the eight-byte error
envelope for IPv4 destination unreachable, redirect, time exceeded and
parameter problem, and IPv6 types 1–4. The MTU is extracted for IPv4
fragmentation needed and IPv6 packet too big. Code validation covers
echo and packet too big. A recognized envelope does not establish validity
of a quoted packet or prove correspondence to a flow. The caller can
inspect quoted bytes beginning at offset eight. Neighbor discovery and
other unsupported types preserve the common fields.

Run `omega build --compare-tests --build-dir build/icmp protocols/icmp/build.omg`
for both echo checksums, address mismatch, error envelopes and short
or unsupported input.

For the RFC 4884 error types, `original_length` converts the Original
Datagram Field length from 32-bit words (IPv4 destination unreachable,
time exceeded and parameter problem) or 64-bit words (IPv6 destination
unreachable and time exceeded) to bytes. Zero means no explicit length.
The value includes padding and is untrusted. Validate it against available
bytes before slicing. The [offline inspector](../../analysis/packet/decode/quotes.omg)
uses this boundary and the quoted IP length without interpreting extensions.
