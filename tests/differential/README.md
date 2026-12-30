# DNS differential checks

Run `make inspect && make -f tests/differential/Makefile` from the root
with jq, TShark and editcap (tested with Wireshark 4.4.19). No live
interface is opened. TShark runs with name resolution disabled and IP
and UDP checksum verification enabled. The Omega inspector produces
its normal JSON Lines output. The jq adapters only normalize representations
for diff. Find all input variants and both sets of rows in build/differential.

The checked-in two-packet capture is compared in native PCAP, editcap
PCAPNG, and PCAPNG cut at the end of the UDP header. The 27 columns in
Makefile order cover frame identity, timestamp, captured and reported
lengths, EtherType, IPv4, UDP and the DNS question and first IPv4 answer.
All six rows matched locally, including absent values. In the cut version
the IPv4 checksum remains valid, the UDP checksum is unverified and no DNS
fields are reported. Network additionally reports short input.

These adapters are fixture-specific. They assume small decimal microsecond
timestamps, unfragmented IPv4, single-valued fields and the two UDP checksum
outcomes above. They do not measure general dissector coverage.
