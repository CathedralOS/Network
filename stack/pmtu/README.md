# Path MTU feedback

`network_pmtu/cache.omg` tracks one caller-owned path. It accepts IPv4
fragmentation-needed and IPv6 packet-too-big errors for recent TCP or
UDP traffic. It never creates routes, emits probes or fragments data.

1. Build a `Path` from local and remote unicast addresses and the current
   scoped routing decision. Use a fresh decision for every operation.
   Pass monotonic milliseconds. Clear the state with `reset` on
   revocation, binding changes or route ID reuse.
2. `budget` returns the maximum IP datagram length including all headers.
   Zero means no usable route. Subtract IP and transport overhead before
   accepting an application write. If the send exceeds this bound, report
   the limit to the caller.
3. Call `remember` for a complete IP datagram committed to transmission.
   This profile accepts unfragmented fixed IPv4 headers with DF set and
   fixed IPv6 headers. It checks lengths and transport checksums, including
   UDP over IPv4. The four latest recorded datagrams each supply a
   correlation token for 30 seconds. Payload bytes are never retained.
4. Feed `feedback` the entire outer IP packet, excluding link padding.
   The outer destination must be local. The unicast ICMP source can be a
   router along the path. Checksum, IP length, type and code are validated.
   The quoted packet may stop after the first eight transport bytes.
   It must match the source, peer, IP length, protocol, IP ID or flow
   label, ports and UDP length/checksum or TCP sequence. TTL and traffic
   class may vary in transit.
5. Only `Lowered` changes the estimate. The new ceiling must be smaller
   than both the old ceiling and the quoted datagram. A reduction clears
   all tokens and lasts ten minutes or until the route expires. Expiry
   restores the configured ceiling for another attempt. A zero MTU from
   a legacy IPv4 router selects the next smaller RFC 1191 plateau.
   IPv4 values below 68 and IPv6 values below 1280 are ignored, following
   the RFC 1191 and RFC 8201 minimums.

The token binds feedback to a recent send and a specific path. It cannot
authenticate a router or distinguish repeated datagrams with identical
quoted fields. The provider remains responsible for interface admission,
grants, rate limits, source selection and expiration. IP options, extension
headers, translated quotes, jumbograms and packetization-layer probes
are outside the profile.

Run `make check-stack/pmtu`. Independent Scapy 2.6.1 vectors use TCP and
UDP with zero-filled payloads, a 1500-byte IPv4 or IPv6 UDP packet and
a 500-byte IPv4 TCP packet. Tests include a decremented quoted IPv4 TTL,
address and checksum mismatches, quote rotation and replay, scoped route
changes, expiry, legacy plateaus and both lower bounds.
