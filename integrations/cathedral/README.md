# Cathedral provider adapter

This opt-in package requires a sibling Cathedral checkout. It directly uses
Cathedral's `cathedral_network_wire/ethernet.omg` Frame, including its 1514-byte
limit and omission of the FCS. Supply endpoints from the authorized provider
route. The provider still owns grants, quotas, revocation and the physical NIC.
Never take a grant, peer identity or deadline from packet bytes.

The adapter composes Network codecs under the untagged fixed-header IPv4 and
IPv6 UDP policies in Cathedral at a7e77ec6. Both require known peers, positive
hop count, nonzero ports, matching lengths and a valid nonzero UDP checksum.
IPv4 checks its header checksum and refuses fragments. IPv6 has no extension
headers in this profile. Ethernet padding is outside the IP length. Return
false means discard. On successful decode only expose bytes from offset 42
or 62 through the declared UDP end. Oversized numeric MACs are refused on
encode instead of being truncated to 48 bits.

Run `omega build --compare-tests --build-dir build/cathedral integrations/cathedral/build.omg`
from Network. Tests use the actual Cathedral Frame and an independent packet
fixture. The original Cathedral UDP modules still use retired Omega syntax,
so the adapter has not replaced them in the OS. The OS boot and guest
network lab remain separate acceptance checks.
