# Streaming capture statistics

- [Response latency](#response-latency)
- [Value distributions](#value-distributions)
- [Packet statistics](#packet-statistics)
- [Time windows](#time-windows)
- [Streaming intervals](#streaming-intervals)
- [Event intervals](#event-intervals)
- [Numeric measures](#numeric-measures)


## Response latency

Use [latency.omg](latency.omg) to combine paired durations measured
on different capture clocks. Start with a zeroed `Distribution`. Call
`add` once per final response with a `Sample` containing the response
packet number, elapsed ticks and the interface's PCAPNG resolution byte.
Use packet zero for missing timing. A positive packet and zero ticks
is a real observation. Pairing requests and checking clock regressions
belong to the caller.

The 3,152 fixed buckets cover the full unsigned tick range. There is a
bucket for zero, a bucket for positive durations below one femtosecond
and 90 buckets per decimal order from 10⁻¹⁵ through 10¹⁹ seconds. They
group the two leading decimal digits, so 10.0 ms and 10.9 ms share a
bucket and 11.0 ms starts the next one. Each occupied bucket stores
its count and the exact observed extrema, including their source packet
numbers. [Clock ordering](../capture/pcapng/order.omg) compares decimal
and binary fractions without converting them to floating point.

`percentile(distribution, percent)` takes a whole percentile from 1 to
100. It rounds the rank upward. If the rank is the first or last in its
bucket the answer is exact. An interior rank lies between its bucket's
observed extrema. A zero rank means an invalid request, no samples or
counter saturation. See the [clock and rank tests](latency_tests.omg)
and [CLI examples](../../tools/inspect/guides/statistics.md#response-latency).

### Response groups

[response.omg](response.omg) tracks 256 distinct numeric keys in
first-observation order. Start with a zeroed Table. Call `add` once
per response, even if the field is missing or repeated. Only a single
occurrence supplies a key. A retained key still updates after the table
fills. Count missing timings within each group separately from absent
or repeated keys and omitted responses.

Use `add_wide` for a 128-bit group key, passing its upper and lower
halves. A folded hash chooses the initial probe. Equality checks both
halves even for colliding hashes. Read the upper half from
`table.upper[group_index]` and the lower from
`table.groups[group_index].value`. The ordinary `add` API uses a zero
upper half. The extra key storage costs 2 KiB per table.

`mean` divides the sum of measured durations by the sample count,
preserving eight decimal chunks of 16 digits each. All supported input
clocks are exact at that precision. Division truncates after the 127 fractional
digits supported by the epoch renderer. Empty groups have no mean. Ties keep the earliest observed
packet. Sample, Bucket, Bounds, Group and Width have stable field
numbers checked by an [external consumer](../../tests/schema/flows.omg).
Do not restore a table from untrusted totals or slots.

## Value distributions

Use `frequency.omg` to count unsigned scalar values without keeping
the input. Call `begin(@mutable table, packet)` for each selected row,
including rows with no values. Packet numbers are positive and may
repeat but cannot decrease. Check its boolean result. Call `add` once
per occurrence. A repeated value can have several occurrences in one
row and several rows in one packet. Each bucket tracks these counts
separately and records first and last packet numbers.

The first 256 distinct values retain exact buckets. New values above
the limit increment `omitted` per occurrence. Later appearances of a
retained value still count. Call `rank` to obtain zero-based bucket
indices in descending frequency with ties in encounter order. Read
only the first `table.count` indices. Check `saturated` before treating
the totals as exact.

### Larger distributions

For a caller-sized index, provide a zeroed array of 1 to 1,048,576
[cells](frequency_index.omg) and a fresh [table](frequency.omg). Use the
same slice for the lifetime of the table.

1. Start each selected row with `frequency.begin`, as above.
2. Call `frequency_index.add(@mutable table, @mutable cells[..], value)`
   for every occurrence. The first distinct values fill the provided cells.
   Later observations of those values still update their exact counts.
3. Call `frequency_index.rank(@table, @mutable cells[..])` and check its
   boolean result. For each `i < table.count`, read
   `cells[cells[i].order].bucket`. The table holds the totals.

An empty cell slice selects compact storage. Use `frequency.rank` and
`table.buckets` in that mode. Keep one storage mode for each table.

The larger index is a compressed binary trie. Each new distinct key
adds one leaf and, after the first, one branching bit. The bit positions
strictly decrease along a path, so lookup examines at most 64 branches
even for keys sharing a long prefix. Ranking uses in-place heapsort
over cell indices and breaks ties by insertion position. The pure
package requires no allocator or host services.

## Packet statistics

Use the pure `network_statistics` package with one zeroed `Statistics`
per capture. Call `observe(@mutable totals, record, @report, selected)`
once in file order with the result of `network_packet`'s `inspect_tree`
for the record. Pass the display predicate's result as `selected`.
Nonpacket records are ignored. No payload or clock service is retained.

`scanned` counts all packets. Every other breakdown covers only selected
packets. `Counts` records frame bytes, packet count, snapshot truncations,
and minimum and maximum original lengths when nonempty. Counters saturate
at the unsigned 64-bit maximum. `saturated` reports overflow of scanned
packet or byte totals. The ten size buckets use original lengths and the
same inclusive lower bounds as TShark's default packet length statistics.

Each interface key is the section number, capture interface ID and SLL2
device index (zero if unavailable). The first 64 keys retain separate
clocks. Earliest and latest are raw ticks. Resolution and whole-second
offset follow the [record model](../capture/pcap/). A backward step
compares consecutive timed selected records of the same key. Untimed
records count toward frame totals. Keep section numbers unique when
combining sources and avoid comparing ticks across independent clocks.

The first 128 distinct layer paths have a one-based ID in observation
order. Parent zero denotes a root. A path includes all its ancestors,
layer kind and IPv6 extension number. This distinguishes stacked VLAN
depths and the same protocol over IPv4 and IPv6. Siblings of one kind
under the same path count one frame per packet. Every occurrence still
contributes its inclusive captured layer span to `span_bytes`. Parent and
child spans overlap. Summing their byte counts would double count traffic.

Inspect `omitted_interface_packets`, `omitted_layers` and `missing_trees`
before reporting coverage. New paths beyond capacity and their descendants
are omitted. Existing entries and frame totals keep accumulating. A nonzero
`bad_checksum` counts packets with observed IPv4, TCP, UDP or ICMP mismatches
once each. Checksum offload may affect local observations.

Run `make check-analysis/statistics` for native and Psi comparisons.

## Time windows

Use [windows.omg](windows.omg) to find events near independently
selected anchors. A `Point` contains a nonzero packet number, raw
timestamp ticks, resolution code and clock identity. Keep untimed
events out of the index. Call `sort` on the populated portion of caller
storage, then `nearest` with that sorted slice, an event and a positive
[width](width.omg). The result identifies the nearest matching packet,
the absolute distance in ticks and whether the event came before it.
Packet zero means no eligible neighbor.

The in-place heap sort takes O(n log n) comparisons. Each query takes
O(log n) comparisons and accepts both endpoints. Neighbors must share
the section, interface, cooked device and resolution. Equal distances
prefer earlier timestamps and then smaller packet numbers. The
[clock tests](window_tests.omg) include binary ticks at 2⁻³² seconds,
decimal picoseconds and the largest unsigned tick difference. See
[the timeline adapter](../../tools/inspect/views/timeline/window.omg)
for preserving input order and marking exact matches.

## Streaming intervals

Import [interval.omg](interval.omg) and initialize a fresh `Series` with
a positive duration. For one second set `seconds = 1`. For 100 ms set
`nanoseconds = 100000000` and leave `seconds` zero. Keep the width fixed
through the scan. [width.omg](width.omg) parses positive decimal seconds
with up to nine fractional digits.

Supply every packet in capture order with
`observe(@mutable series, record, device_index, selected)`. Use the packet
report's device index, or zero if unavailable. Emit the returned row
whenever `row.counts.packets` is nonzero. At EOF, also emit the nonempty
rows from `remaining(@series, row_index)` for
`0 <= row_index < 2 * series.count`.

The first timed packet on each section, interface and device defines
that clock's origin even when excluded by the filter. An interval of
index *k* starts at origin plus *k* times the width and excludes the next
boundary. Compute its exact first instant with `start(row, width(@series))`.
The calculation preserves the origin's decimal or binary capture
resolution, including fractions below one nanosecond. A width longer
than the entire timestamp domain still covers every observation at or
after the origin. Empty intervals consume no rows or iterations.

For a width spanning a whole number of capture ticks the clock caches
an integer tick divisor. Otherwise multiply the unsigned timestamp
difference by one billion and divide by the scaled width in 128-bit
arithmetic. This avoids moving the boundary on a 1,024 Hz clock when
100 ms corresponds to 102.4 ticks. The [width tests](width_tests.omg)
check both sides of the boundary, including earlier packets.

Only the largest selected time bucket remains open per key. Older selected
observations produce additive rows with `late` set. An observation before
the origin uses `negative=true` and an unsigned index magnitude, rounded
away from zero. Combine rows by scope and signed index, summing counts
and taking the minimum and maximum of the length extrema. Untimed packets
form a separate row per key with `timed=false`.

Storage is bounded to 64 keys across the capture. Each timed record can
reserve a key. Selected untimed records can also reserve a key. A
resolution code above 255, a clock profile change, an invalid width,
an index magnitude exceeding 64 bits or an untracked key increments
`omitted` for selected packets. The totals
in `selected` include those packets. Counts saturate at the unsigned
64-bit maximum and `saturated` indicates overflow.

## Event intervals

Set the width in `EventSeries.packets` as for a packet series.
Call `observe_events(@mutable series, record, device_index, events)`
once per packet in capture order. Supply the number of selected events
completed by the packet, including zero for an unrelated packet. Emit
each returned row with nonzero `events`. At EOF use
`remaining_events(@series, row_index)` over the same two rows per clock
as above, up to `2 * series.packets.count`.

A packet that completes several matching events contributes its length
once to `row.packets.counts`. Late, untimed and omitted events follow
the same clock rules as their packets. Check `series.packets.saturated`
and both omission counts before treating the totals as complete.
See [event interval reports](../../tools/inspect/guides/intervals.md#event-intervals)
for a DNS example.

## Numeric measures

Use [measures.omg](measures.omg) with a `Series` or the packet series
inside an `EventSeries`. The optional `Accumulator` holds four unsigned
measures for the same 64 clocks. Each clock has one active and one
untimed group. The accumulator also holds the current packet and overall totals.

1. For each selected packet or event, call
   `include(@mutable accumulator, column_index, values)` once per requested
   measure, passing all occurrences for that row. Use indices 0 to 3.
   An empty slice contributes no row. A zero value contributes one.
2. Save the packet series' `omitted` count. Observe the packet once with
   the usual interval API. For a selected packet pass the returned
   packet row to `advance(@mutable accumulator, @series, record, device, row, omitted)`.
   Pair its result with the emitted interval. A late packet emits its own
   group without changing the open one.
3. At EOF use `remaining(@accumulator, row_index)` for each corresponding
   nonempty packet row. `accumulator.totals` includes selected values from
   omitted clocks. Check `saturated(@accumulator)` before using totals.

The [CLI guide](../../tools/inspect/guides/intervals.md#numeric-measures)
explains repeated fields and coalesced messages.
