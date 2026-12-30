# Measure traffic over time

[Inspector guide](../README.md) · [Other statistics](statistics.md) · [Exit codes](../README.md#exit-codes)

Use `--interval SECONDS` to count traffic on each capture clock. Set a
[decimal width](#read-an-interval-start) to resolve short bursts. Choose a
[packet scan](#traffic-intervals) for wire lengths or an
[event scan](#event-intervals) for TCP and application observations.
To compare several services at once, use [a shared service clock](timeline.md#count-services-on-a-shared-clock).
Add [numeric measures](#numeric-measures) to compare several quantities
in one pass. Run the commands from the Network root.

## Compare new and repeated TCP bytes

```sh
gzip -dc tests/differential/stalled.pcap.gz >build/stalled.pcap
build/inspect/inspect build/stalled.pcap --tcp --interval 1 \
  --sum tcp.analysis.new_bytes,tcp.analysis.repeated_bytes,tcp.payload_length \
  --flows 1 --where 'tcp.stream=0'
```

All three measures use the same boundaries. This Linux capture contains
one stalled receiver. The first second includes 1,024 repeated payload
positions. The later interval contains no repeats.

| Interval | New bytes | Repeated bytes | Declared payload bytes |
| --- | ---: | ---: | ---: |
| 0 | 65,536 | 1,024 | 66,560 |
| 1 | 94,464 | 0 | 94,464 |
| Total | 160,000 | 1,024 | 161,024 |

These are byte counts over the observed part of each interval. The last
interval may cover less than a full second. Check
[coverage uncertainty](tcp.md#payload-coverage) before interpreting new
and repeated positions. Short captures can also leave declared bytes
unobserved. Use the summary's `coverage_unknown` count to spot missing
measurements.

## Read an interval start

Choose a positive width with a whole seconds part and up to nine
fractional digits, such as `0.001`, `0.1`, `1` or `1.25`. The output
field `seconds` removes trailing fractional zeros. For the same stalled
capture, group TCP data into 100 ms bins.

```sh
build/inspect/inspect build/stalled.pcap --tcp --interval 0.1 --sum tcp.payload_length |
  jq -r 'select(.kind=="event_interval") | [.index,.start_epoch,.packets,.measures[0].sum] | @tsv'
```

| Index | First instant in Unix seconds | Packets | Payload bytes |
| ---: | ---: | ---: | ---: |
| 0 | 1798618624.800741000 | 70 | 66,560 |
| 2 | 1798618625.000741000 | 2 | 0 |
| 7 | 1798618625.500741000 | 1 | 0 |
| 13 | 1798618626.100741000 | 96 | 94,464 |

`start_epoch` is the left boundary of the bin, including the interface
clock offset. It can precede the first selected packet in that bin.
Keep this value as a string to retain sub-nanosecond capture precision.
An untimed row has no index or start. If a bin starts before the
representable [epoch range](../../../analysis/capture/pcapng/README.md#decimal-epoch-seconds), its start is null
and the signed index still identifies it.

A very long gap needs no intermediate empty rows. If an index magnitude
cannot fit in 64 bits the summary includes the selected traffic,
records the omission and returns exit 4. Treat these totals as incomplete
when reconstructing the timeline.

## Numeric measures

Place `--sum FIELD,...` immediately after the interval width. Select up to
four distinct unsigned fields. The [field syntax](filters.md#metadata-and-span-columns)
also supports a zero-based occurrence such as `dns.answer.ttl[1]`,
coordinates and occurrence counts. Use `--filters` for field types.
Flags, addresses, decimal durations, formatted timestamps, text and raw
payload columns cannot be summed. Raw tick fields have clock-specific
units. Compare them only across compatible resolutions.

```sh
build/inspect/inspect tests/differential/dns-answers.pcap --interval 1 \
  --sum 'dns.answer.ttl,dns.answer.ttl[1],dns.answer.ttl@count,frame.length'
```

Each interval and its summary include a `measures` array in request
order. Here the first measure contains values 120, 300 and 600 from
one packet. The second packet contributes no TTL. In contrast,
`dns.answer.ttl@count` contributes a value on **both** packets, 3 and 0.

```json
{"field":"dns.answer.ttl","rows":1,"count":3,"sum":"1020","minimum":"120","maximum":"600","saturated":false}
```

- `rows` counts selected packets or events with a value. `count`
  counts individual occurrences. For the arithmetic mean divide
  `sum` by `count` when positive.
- `sum`, `minimum` and `maximum` use decimal strings to preserve
  64-bit values. A missing measure has zero rows, count and sum and
  omits both extrema. An observed zero has count at least one.
- Saturating a measure sets `saturated` on the affected result and
  summary and returns exit 4. Add late rows by summing counts and sums,
  and combining the extrema of nonempty groups.

In event scans, projected packet fields repeat for each selected event.
For two DNS messages completed by one 103-byte frame, a `frame.length`
measure adds 206. The enclosing interval's `original` still counts the
packet once and reports 103. Use that outer count for wire volume.

## Traffic intervals

```sh
build/inspect/inspect tests/differential/tcp-dns.pcap --interval 3 --where 'tcp.payload_length>0'
build/inspect/inspect tools/inspect/fixtures/fragments.pcapng --interval 5
```

`--interval SECONDS` counts packets, captured and original bytes,
truncations and length extrema per section, interface and device.
Bin zero starts at the first timed packet in each scope before filtering. The first example produces
one packet and 41 bytes in bin zero, then three packets and 263 bytes in
bin one. The empty last bin has no row.

An `interval` row uses the exact raw `origin` timestamp, resolution and
clock offset. Its signed decimal `index` counts intervals from that origin.
The left boundary is included. No capture timestamp implies a null index.
Packet order need not match timestamp order. Add `late:true` rows into
the corresponding signed bin when grouping results. They can also be
the only observation in a bin. The second example includes a late packet
in bin 11 of the binary-resolution interface.

The final `interval_summary` covers all selected packets. Check `omitted`
and `saturated` before reporting totals. See the
[streaming model](../../../analysis/statistics/README.md#streaming-intervals)
for the 64-clock bound and exact grouping rules.

## Event intervals

Use `--interval SECONDS` after `--decode NAME PORT` or `--tcp` to count
events in capture order. The [traffic clock rules](#traffic-intervals)
apply to the whole input, including packets on other ports.

```sh
build/inspect/inspect tests/differential/tcp-dns.pcap --decode dns 53 --interval 1
build/inspect/inspect tests/differential/mqtt.pcap --decode mqtt 19883 --interval 1 --where 'mqtt.msgtype=3'
build/inspect/inspect tools/inspect/fixtures/objects.pcap --decode http 38080 --interval 5 --where 'http.response'
build/inspect/inspect tests/differential/joins.pcap --tcp --interval 1 --flows 8 --where 'tcp.analysis.acks_frame'
```

An `event_interval` row counts each selected event on the packet that
completed it. `packets`, `captured` and `original` count that packet once,
even if several messages match. For example, the first command finds
two DNS messages in one 103-byte packet in bin 3. Bins 4 and 5 each
hold one 80-byte packet. The four messages total three completing
packets and 263 captured bytes. Earlier segments of a split message
only count if they also complete a matching event.

Read `event_interval_summary` for totals, including `late_events`,
`untimed_events`, `omitted_events` and `saturated`. The final profile
summary still reports decoder limits and untracked conversations.
Only nonempty bins appear. Add any late rows to their signed bins.
Interval output requires a capture-order scan. Choose one of interval,
value, latency or TSV output per invocation.
