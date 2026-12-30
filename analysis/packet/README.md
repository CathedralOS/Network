# Packet evidence

Call `inspect(frame, link_type, original_length)` on one record. The returned
Report owns up to 48 numeric fields and no references into the capture.
Offsets start at the first byte of the frame. Add the capture record's offset
to locate a field in the file. Field IDs are stable, and `name(id)` provides
the query spelling. A repeated ID represents another occurrence in wire order.

Supports Ethernet II (1) with up to two VLAN tags and raw IPv4 (228).
The UDP decoder sees only bytes inside the IP length. Port 53 selects the DNS
decoder heuristically. The report includes the DNS header, first question
and first answer header, with an address value for an IN A answer. OK means
these supported fields decoded. It says nothing about omitted sections, the
trustworthiness of a sender or whether delivery should be permitted.

- SHORT marks a capture shorter than the original. INVALID includes lengths
  that cannot fit a complete supplied frame. Fields already available survive.
- FRAGMENT stops before transport decoding. UNSUPPORTED stops at an unknown
  layer or profile. LIMIT includes frames larger than 256 KiB.
- UDP checksum status values 1–4 mean absent, valid, mismatch and unverified.
  The derived status points at the checksum field, and IPv4 checksum validity
  spans its header. A mismatch alone cannot distinguish damaged traffic from
  a host capture taken before checksum offload.

The independently authored fixture matches the loopback example's DNS facts.
Tests check all 88 shortened prefixes, derived evidence, checksum disagreement,
fragment gating and link type refusal on both execution engines.
