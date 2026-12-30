# Ethernet II

`wire.omg` accepts a slice beginning at the destination MAC. Supply the
captured frame without preamble or FCS. The view reports MAC addresses
as network-order 48-bit integers and at most two 802.1Q or 802.1ad tag
pairs. For each TCI the bottom 12 bits contain the VLAN ID. The upper
bits remain available for priority and drop eligibility.

On OK, header_length locates the EtherType payload. The total length is
the supplied slice length including any Ethernet padding. Bound the next
layer by its own declared length. SHORT reports the next required header
boundary. IEEE 802.3 lengths and a third recognized VLAN tag are
UNSUPPORTED. The reserved 1501–1535 interval is INVALID.

`encode_header` needs a source, destination, final EtherType, tag count
and any TPID/TCI pairs. It returns 14, 18 or 22 bytes written, or zero
without mutation. The caller handles padding and FCS.

Run `omega build --compare-tests --build-dir build/ethernet protocols/ethernet/build.omg`
from the repository root for plain, single and stacked tag vectors,
truncated input, unsupported formats and capacity refusal.
