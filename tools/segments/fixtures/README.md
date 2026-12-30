# Mixed-clock capture fixtures

Both hand-assembled files reuse the 32 IPv4 bytes from the first frame
of [selected.pcap](../../capture/selected.pcap), with a raw-IP link type
and no Ethernet header.

- [nano.pcap](nano.pcap) is big-endian nanosecond PCAP. Its four packets
  have times 1.000122999, 1.000123000, 1.000123001 and 2 seconds.
- [clocks.pcapng](clocks.pcapng) starts with a little-endian section.
  Interface 0 uses decimal microseconds with offset +1 second, and
  interface 1 uses binary 2^-10 seconds with offset -1 second. Three
  packets carry raw ticks 1024, 123 and 3072 on interfaces 1, 0 and 1,
  giving times 0, 1.000123000 and 2 seconds. A big-endian second section
  assigns ID 0 again. It uses 2^-10 seconds with offset +1 second and
  3072 ticks for an absolute time of 4 seconds.

Together with the microsecond [source](../../capture/selected.pcap)
and the four [link interfaces](../../../tests/differential/links.pcapng),
the files give 17 packets on nine interfaces. The test checks a three-way
tie at 1.000123000 between one-nanosecond neighbors and a second tie at
2 seconds. See the [timestamp merge](../README.md#timestamp-merge).
