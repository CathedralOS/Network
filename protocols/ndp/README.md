# IPv6 neighbor messages

Use `wire.omg` to read or write IPv6 Neighbor Solicitation (135) and
Advertisement (136) packets for Ethernet, beginning at the IP version
byte. Pass the captured IP slice to `decode`. For `encode`, supply the
source, destination, target, kind, any advertisement flags, and optionally
a unicast MAC with has_mac. The return value is 64 or 72 bytes written,
or zero on refusal.

The profile checks hop limit 255, ICMPv6 checksum and code, target and
source addresses, solicited advertisement destination, and Ethernet
link-layer option lengths. Source address zero is accepted only for a
duplicate-address probe to the corresponding solicited-node group
without a source link-layer option. Fragment headers are refused under
RFC 6980. Other extension headers are unsupported. Unknown well-formed
options are skipped within a 32-option budget. Duplicate relevant
link-layer options and zero-length options are refused.

Refer to RFC 4861 sections 4.3–4.4 and 7.1 and RFC 4862 section 5.4.
The caller owns neighbor policy and duplicate address detection.
Run `make check-protocols/ndp` to verify an independent advertisement,
solicitation and duplicate probe checksums, malformed options, hop limit,
short captures and capacity refusal.

## Router discovery

`router.omg` emits a 48-byte Router Solicitation to ff02::2 from the
unspecified source. Its decoder accepts fixed-header Router Advertisements
from link-local sources, validates checksum, hop limit 255 and code,
and reports up to four prefix options, one Ethernet source address and
one MTU within 32 options. It rejects fragments, malformed options and
duplicates of the latter two singleton options. Unknown options are
skipped. All reported lifetimes are seconds. The caller must check
`status == OK` and apply router, destination, prefix and interface policy
before using any advertisement. This parser does not authorize a route.

Tests use Scapy 2.6.1 ICMPv6ND_RS and ICMPv6ND_RA vectors, including
checksum-valid malformed options. See RFC 4861 sections 4.1, 4.2 and 6.1.

## Structural observations

[fields.omg](fields.omg) reads a slice beginning at the ICMPv6 type byte.
`read` reports the fixed header size for types 133–136 and whether those
bytes are complete. `option` reads one option at a supplied offset. Its
`units` are eight-byte words and `length` is bytes. Only a complete option
of the correct type and size supplies a MAC, MTU or prefix. Check bounds
and impose an option budget while iterating. Both endpoint readers use
these routines before applying their validation rules. For passive capture
use [packet evidence](../../analysis/packet/) with the full frame.
