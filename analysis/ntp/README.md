# NTP evidence

`{network_ntp_observe}/observe.omg` implements the
[UDP observation contract](../dissector/) using the [wire reader](../../protocols/ntp/).
It imports neither the inspector nor a clock. `schema()` selects UDP port
123, layer 21 and global IDs 200–212. `name(0)` names the protocol.
Codes 1–13 return the following public names in order.

| IDs | Fields | Interpretation |
| --- | --- | --- |
| 200–203 | ntp.leap, ntp.version, ntp.mode, ntp.stratum | Unsigned header fields |
| 204–205 | ntp.poll_raw, ntp.precision_raw | Raw bytes of signed exponents |
| 206–207 | ntp.root_delay_raw, ntp.root_dispersion_raw | Raw 16.16 words, signed delay and unsigned dispersion |
| 208 | ntp.reference_id | Four bytes in network order |
| 209–212 | ntp.reference, ntp.origin, ntp.receive, ntp.transmit | Exact 32.32 words |

A capture cut inside the fixed header retains the first-byte fields when
available. A declared payload too small for a v4 time message is invalid.
Unsupported versions and control modes retain their version and mode.
The leap field is omitted in modes 6 and 7. Trailing data keeps the v4
header evidence but prevents a complete diagnosis.

Run `make check-analysis/ntp` for the adapter in isolation. The
[TShark fixture](../../tests/differential/ntp.pcap) exercises both directions,
field values, spans, hierarchy and selection via the standard inspector.

## Pair messages

[`transactions.omg`](transactions.omg) owns one bounded `Table` for a
single interface clock. Start with a zeroed table. Call `observe`
once per candidate UDP datagram in capture order, before filtering.
Pass the captured UDP payload, its declared length, a strictly
increasing nonzero packet number, the capture clock and a stable
flow ID with direction. Scope flows by section, interface, device,
VLANs and both IP addresses and ports. Flow zero reports a tracking
limit. Start a fresh table when the capture section changes.

Use one lifetime in ticks for the whole table. Zero disables expiry
when the interval cannot be represented. Time advances to the greatest
observed tick. A lower timestamp records `backward` and cannot revive
expired requests. Missing timestamps can still support packet links.
A query expires when its age reaches the lifetime, even if answered.

- A client transmit word and server origin word must agree in all 64
  bits on opposite sides of one flow. Zero is never a token. Full
  NTPv4 time messages with extensions are outside this pairing profile.
- A first unique response is `Matched`. Keep all 48 reply bytes to tell
  a `Duplicate` from a `Conflict`. Reused tokens can have several
  candidate requests including answered ones. Report `Ambiguous` and
  leave every candidate intact.
- A seventeenth retained request displaces the oldest packet. Until its
  original expiry, suppress unique matches throughout this clock.
  A cut possible client request also marks that clock uncertain for
  one lifetime. The returned `Finding` reports the displaced packet,
  candidate packet numbers and expired unanswered requests.
- A one-based `query_slot` ties an opening or unique reply to one of
  the 16 slots. Bit zero of `candidate_slots` refers to slot one.
  [Exchange selection](../../tools/inspect/views/ntp_exchanges.omg)
  uses the mask to invalidate a disputed pair before writing any bytes.

Run the [inspector examples](../../tools/inspect/guides/ntp.md)
to compare a capture delay with the server's modular processing
interval and inspect an unauthenticated alarm. Use the
[client](../../clients/ntp/) for active SNTP policy.
