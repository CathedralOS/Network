# ARP

Decode the payload following EtherType 0x0806 with `wire.omg`. This
RFC 826 profile handles Ethernet and IPv4 requests and replies. It
retains the hardware and protocol metadata for other address families
and returns UNSUPPORTED. Contradictory address lengths in the supported
profile return INVALID. A complete message consumes 28 bytes excluding
link padding.

For `encode`, set the operation and four address fields. Use zero for
an unknown target hardware address. The writer returns 28 on success
or zero without writing on refusal. The provider checks the Ethernet
source, request correlation and cache policy before using any answer.

Run `omega build --compare-tests --build-dir build/arp protocols/arp/build.omg`
for request and reply vectors, padding, truncation and unsupported cases.
