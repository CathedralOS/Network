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
