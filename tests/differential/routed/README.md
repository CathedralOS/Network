# Two sides of a Linux router

`left.pcap` and `right.pcap` come from simultaneous tcpdump observations
on the two veth ports of an isolated Linux network namespace. Each port
connects to a private endpoint namespace. No default route or external
interface was present. The router used IPv4 and IPv6 forwarding, with
addresses ending in .1 and ::1. The endpoints used .2 and ::2 in
198.18.1.0/24 and 198.18.2.0/24, and 2001:db8:1::/64 and
2001:db8:2::/64. Only generated UDP traffic on port 32000 was recorded.

A socat echo peer returned the seven bytes in each request. Four rounds
sent a decimal digit (1 to 4), a hyphen, the IP family (`IPv4` or
`IPv6`) and a newline. Source ports were 33000 plus the round for
IPv4 and 34000 plus the round for IPv6. Each tcpdump read 16 packets
with a full snapshot and reported zero kernel drops. All 16 complete
pairs have different Ethernet addresses and hop counts.

After `make inspect`, run
`make -f tests/differential/Makefile compare-routed`. Editcap drops
three observations and writes PCAPNG. [The comparison](compare.mk)
checks the remaining 13 pairs against [a join](pairs.awk) using only
UDP ports and payloads emitted by TShark. Each key occurs once per
file. The check includes both packet numbers and epoch times, IP version,
IP length, both hop values and IPv4 header checksum validation. Reverse
order, exact equality and one changed payload byte exercise refusal and
accounting. The [guide](../../../tools/inspect/guides/captures.md#compare-across-a-router)
describes ambiguity on repeated packets.
