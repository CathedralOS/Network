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
