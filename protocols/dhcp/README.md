# DHCPv4

This RFC 2131/2132 Ethernet profile reads a UDP payload beginning with
the BOOTP operation. The view retains the transaction ID, client MAC,
flags, seconds, hops, and all four IPv4 address fields. The BOOTP next
server address and DHCP server identifier remain distinct. The caller
checks sender identity, port pair, operation and message type before use.

The option walker examines at most the first 4096 bytes and 64 non-PAD
options. Start at offset 240 and call `option` using each returned
next_offset to inspect raw occurrences. Stop on non-OK, END or the
caller’s own budget. For a regular option the value occupies the final
length bytes before next_offset. Unknown codes are skipped. Duplicate
recognized scalar fields and repeated router or DNS lists are rejected.
A single list exposes its first address. Overloaded fields and DHCP
message types outside the first eight are UNSUPPORTED. Missing END is
SHORT, or LIMIT when traversal exhausted its budget.

`encode` constructs a canonical 300-byte message, deriving BOOTP operation
from message_type. Set other fields in a View. Nonzero scalar options are
emitted in fixed slots, with unused slots padded. The writer neither
reproduces arbitrary options nor validates endpoint policy. Zero return
leaves output untouched.

Run `omega build --compare-tests --build-dir build/dhcp protocols/dhcp/build.omg`
for independent discovery bytes, offer round trip, malformed options,
cookie, capacity and traversal limits.
