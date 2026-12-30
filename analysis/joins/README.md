# Which DNS answers preceded this connection?

Use [the inspector guide](../../tools/inspect/guides/joins.md) for a
capture file. Use `network_joins` for an already decoded packet stream.
The package reads slices and capture metadata. The caller owns storage,
packet order and the decision to publish a result.

## Follow a connection

1. Number every record from 1 in capture order. Obtain its
   [packet report](../packet/) and a [bidirectional flow](../conversations/)
   scoped by capture section, interface, device, VLAN stack, addresses
   and ports. Use the first packet number as the stable flow ID.
2. Retain one [answers.Table](answers.omg) per capture. For UDP, pass
   `observe` the table, packet number, flow ID, reverse flag, capture
   record, report and corresponding frame. It pairs conventional unicast
   port 53 A or AAAA questions in class IN using the [DNS timeline](../dns/).
   Each interface has 16 pending questions and a 30-second expiry.
   Moving to a new section or interface clock starts a fresh timeline.
3. At the first TCP packet, call [connect.lookup](connect.omg) with the
   table, packet number, capture record and report. A SYN from the same
   client to an address from an earlier reply can yield a candidate.
   The link scope and family must match. A packet seen midstream cannot
   establish who initiated the connection.
4. Keep the returned `Finding`. Follow each `reply_index` in `live`
   and `rejected` into the append-only reply table to recover the
   original query and reply packet numbers. Use the same flow's
   [handshake timing](../conversations/timing.omg) for subsequent packets.

## What counts as evidence?

[Address selection](../../protocols/dns/rrset.omg) validates each complete
response and follows CNAME chains within its Answer section. A standalone
alias, an address supplied as glue or a name that happens to match a later
question cannot supply a destination. No cross-response alias cache is
inferred. The association says nothing about authenticity or the name
chosen by the application.

[Age classification](age.omg) compares exact capture instants including
binary fractions and signed offsets. The SYN must fall in the interval
from receipt up to, and excluding, receipt plus the minimum address and
alias TTL. Zero or high-bit TTLs are expired. Missing or backward time
stamps cannot supply a live candidate. A raw tick difference is available
only for comparable clocks.

## Bounds and checks

Storage covers 32 interface IDs and 256 retained reply sets per capture.
The reader accepts up to 32 resource records per response, eight aliases
and eight addresses. Each finding counts all matching replies and keeps
eight live and eight rejected references. Check `limited`, counts over
eight, pending query eviction and omitted DNS input before presenting
evidence. Additional complete records on queries are skipped after
framing checks. Multicast, fragmented DNS and DNS over TCP are outside
the scope of this join.

Run `make check-analysis/joins` for [native and Psi cases](tests.omg).
[Capture comparisons](../../tests/differential/joins.mk) check the same
workflow against TShark.
