# IPv6

Pass an IPv6 slice to `wire.omg`'s `decode`. The returned view includes
the fixed RFC 8200 fields, the total length in bytes excluding any link
padding, and an ordered list of up to eight extension spans. The walker
recognizes Hop-by-Hop Options, Routing, Destination Options, Fragment and
Authentication headers. It validates structural lengths only. It does
not validate option bodies or authenticate a packet. Hop-by-Hop must be
first. A ninth recognized extension returns LIMIT. ESP and possible
jumbograms return UNSUPPORTED.

For complete packets, status is OK, protocol is the resulting Next Header
number, and header_length marks the following bytes. Protocol 59 means
no next header. Stop at a non-atomic fragment even if it points at another
extension. Reassemble before further parsing. Fragment offsets are in
bytes. An atomic fragment records has_fragment_header and permits
continued traversal. If routing_pending is true, the final destination
must be resolved before calculating an upper-layer checksum.

SHORT denotes unavailable captured bytes and INVALID denotes a structural
contradiction. The view retains complete preceding extensions. Do not use
a partial chain's header_length as a transport offset.

`encode_header` writes 40 bytes or returns zero without mutation. Supply
the initial Next Header and payload length including any extensions.
The caller writes extension bodies and payload separately. For transport
checksums use the upper-layer length and the final destination with
`network_internet/checksum.omg`'s `pseudo_ipv6`.

Run `omega build --compare-tests --build-dir build/ipv6 protocols/ipv6/build.omg`
from the repository root. Fixtures exercise traffic class and label,
lengths, extension spans, fragments, truncation and the work limit.
