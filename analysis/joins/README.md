# Which DNS answers preceded this connection?

Use [the inspector guide](../../tools/inspect/guides/joins.md) for a
capture file. Use `network_joins` for an already decoded packet stream.
The package reads slices and capture metadata. The caller owns storage,
packet order and the decision to publish a result.

## Compare a TLS name to DNS candidates

[service.omg](service.omg) keeps names in separate opt-in storage.
When `answers.observe` appends an answer, pass `remember` its zero-based
reply index and DNS payload. Call `compare` on the opening's retained
finding with a complete visible SNI. Its numbered result contains only
agreement status and matching packet numbers. The [TLS adapter](../../tools/inspect/views/joins/tls.omg)
checks the TCP and TLS ordering before using `elapsed` for the complete
query-to-reaction duration. See [the worked example](../../tools/inspect/guides/joins.md#follow-the-first-tls-response).

## Compare an opening QUIC Initial

Call [connect.initial](connect.omg) only after the [QUIC correlator](../quic/)
identifies a new attempt on the client side. Give it the actual packet
number, clock and transport report of the opening Initial. Retain the
returned snapshot per attempt. A later answer, repeated Initial or
Retry must not revise the candidate list. The function checks the UDP
direction is distinguishable, both addresses are unicast and the report
is unfragmented. It does not inspect QUIC bytes. No DNS name match is
implied. See the [report and example](../../tools/inspect/guides/quic.md#compare-previous-dns-answers).

## Follow DNS across transports

Use [fallback.omg](fallback.omg) for UDP truncation followed by DNS over
TCP. The [CLI guide](../../tools/inspect/guides/dns.md#follow-a-truncated-udp-answer)
shows a complete example.

1. Keep a zero-initialized `fallback.Table` for the capture. Correlate UDP
   on each interface with [the DNS timeline](../dns/timeline.omg). Call
   `datagram` with the result, packet report, clock, payload and display
   selection. Every identifiable response with TC set needs to reach
   the table, including those hidden by a display predicate.
2. For each full DNS over TCP message, call `message` with its own
   [connection timeline](../streams/dns_timeline.omg), the frame report
   and an independent validity check of the DNS bytes. Use the same
   stream number for both directions. Supply the first and last packets
   of the framed message and its one-based ordinal within that sender.
3. Read each selected row's `evidence` after the capture ends. The
   `Status` and `Evidence` tags are numbered. The transient DNS query slot
   stays local to the candidate. It disambiguates coalesced questions
   that share the same completion packet. Names are retained internally
   for case-insensitive comparison only.

The table holds at most 256 TC responses. A nonzero `omitted` count
invalidates the report. Respect losses reported by either transport's
own tracker as well. A recognized reply can have a negative DNS result.
A correlation indicates an observed sequence. It cannot establish
why an application opened a connection.

### Select packets for a transport retry

Use [fallback_packets.omg](fallback_packets.omg) for verified replay.
Call `include` for every selected row after correlation ends. Pass
`valid_request` only for a complete original UDP question and an
unambiguous TCP direction. The [event adapter](../../tools/inspect/views/events/dns_fallback.omg)
checks the query's packet number before its transient slot can be reused.
If any selected exchange is incomplete, discard the entire selection.

The selection holds four ranges per exchange. Exact UDP packet numbers
share one group. Each TCP sender has a separate group and up to one
range per message. A sorted table permits binary search even when
responses arrive out of order. On replay, check `datagram` for UDP and
`segment` for TCP with the original stream number and direction.
[Unit tests](tests.omg) cover adjacent and split messages, hidden
senders, out-of-order responses and all-or-nothing selection.

## Replay one opening

The [capture adapter](../../tools/inspect/views/joins/capture.omg)
collects the packet numbers from a completed row. It keeps both reply
lists, including expired and unpaired observations, and the handshake
references. It uses the [same packet set](../tcp/links.omg) as TCP
segment selection to deduplicate shared answers. See the
[worked example](../../tools/inspect/guides/joins.md#save-the-referenced-packets).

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

## Export a reference

Before releasing the answer table, follow a live or rejected reference
to its retained reply. Pass the first TCP packet number, its original
record, the reply and the reference reason to [`describe`](evidence.omg).
The resulting `Evidence` owns 13 numbered fields. A zero query packet
means unknown. Test `has_delay` and `comparable` separately before using
the two durations. [Inspector output](../../tools/inspect/guides/protobuf.md#dns-and-tcp-openings)
shows how to represent absence and zero independently.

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
