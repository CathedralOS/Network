# Passive TCP reconstruction

Use one fresh `network_tcp_observe` [Stream](reassemble.omg) per direction
of a connection. The caller owns flow identity, capture order, lifecycle,
fragment reassembly and checksum policy. This observer neither transmits
nor assumes which bytes a receiving implementation accepted.

Supply `observe(stream, record_id, bytes, declared)` with a unique nonzero
packet ID, a slice starting at the TCP header, and the original TCP segment
length derived from IP. Exclude link padding. The fixed 4,096-byte window
indexes sequence values modulo 2³² and retains packet IDs for each byte.
Budget about 73 KiB per direction.

* A SYN places the first payload byte one position after the segment
  sequence. FIN consumes another sequence number after the declared
  payload. `right_edge` includes that marker and can be beyond gaps.
* A midstream first payload creates a provisional base. Earlier data can
  prepend to it until a SYN or retirement fixes the left boundary.
  Control-only observations such as bare ACKs or resets report `CONTROL`
  without inventing an origin or retiring bytes.
* `Finding.expected` and `captured` count payload octets when the header
  and size fit the profile. `SHORT` can still insert an observed prefix
  and mark the remaining range as a gap. An incomplete header inserts
  nothing. A gap can reflect ordinary reordering, loss or truncation.
* `inserted`, `repeated` and `disputed` count new bytes, repeats of the
  first observation, and differences from the first observation.
  Conflicting overlap retains the first value and first different value
  with both packet IDs. Later differences are counted in the finding.
* `inspect(stream, offset)` returns `DATA`, `DISPUTED`, `GAP` or `ABSENT`.
  Read the value only for observed bytes. `span` groups adjacent positions
  with the same status and provenance. Advance by the returned length
  until zero. Both offsets are relative to the current base.
* `read(stream, output)` copies only the continuous undisputed prefix.
  It never fills holes. Record findings before advancing the window with
  `discard(stream, count)`. This explicit operation may also skip missing
  or disputed ranges and erases retired evidence.

A segment that starts before a fixed left boundary gets `OUTSIDE`, even
when part of it overlaps retained data. An exact half-space separation
gives `AMBIGUOUS`. A segment whose span would exceed capacity gets
`LIMIT`. These refusals leave retained data unchanged. A contradictory
SYN or FIN placement inside the window, or payload extending beyond FIN,
records `boundary_conflict` and disables prefix export. Per-byte evidence
remains available. Reset the observer for a new connection incarnation.

Run from the repository root.

```sh
omega build --compare-tests --build-dir build/tcp-observe analysis/tcp/build.omg
```

The suite covers a full ring, sequence wrap, holes, late arrival, capture
truncation, midstream prepend, repeated bytes, disputed overlap, boundary
conflicts, capacity refusal and slot reuse.

## Complete directional export

`export.omg` is a second pure observer for extracting a complete byte
sequence. Use a fresh `Stream` and the same zero-filled scratch slice for
one sender in one connection. Call `observe` with each TCP segment starting
at the TCP header and the full declared TCP segment length from IP. Use
one additional scratch byte for the coverage map for every eight payload
bytes. For example, 1152 KiB of scratch admits 1 MiB of payload.
The capacity is bounded to less than half the sequence space.

After the last observation, only a `COMPLETE` status permits reading
`scratch[..stream.extent]`. The first observed segment must include SYN.
FIN fixes the end. Reordered payload and matching retransmissions can fill
holes left by truncated segments. Any conflicting byte, incompatible
boundary, observed reset, invalid TCP header, out-of-range offset or
capacity failure disqualifies the export. The caller must reject a reset
seen in the opposite direction as well. These are passive sequence
observations. They provide no proof of checksum validity, acknowledgement
or application delivery.

Use `reassemble.omg` when packet provenance, partial evidence or competing
byte values matter. The complete observer stores presence bits and the
first observed value alone.

## Sequence and cumulative ACK evidence

Use [sequence.omg](sequence.omg) with a zeroed `Pair` for one TCP
incarnation. Call `observe` in file order with the sender direction,
explicit packet ID and clock stamp, a TCP slice and its original segment
length from IP. No payload bytes are retained. SYN and FIN each occupy one
position. The next sequence includes declared data even after a short
capture. Check the separate declared and captured payload lengths.

`Initial` establishes a sender edge. `Contiguous` starts at that edge.
`Ahead` reports a gap to the new start. `Behind` reports how far the start
lies below the edge. A late segment may fill a gap, repeat bytes or overlap
other data. Use byte reconstruction to compare actual values. A half-space
ambiguity invalidates the reference. Pure ACKs do not advance sequence
position. A reset clears pending timing observations and ends this pair.

The observer retains up to 64 unacknowledged segment boundaries per sender.
A full queue evicts its oldest boundary and names that packet. A gap,
overlap, ambiguous serial comparison or ACK beyond the observed edge drops
uncertain history. An ACK newly covering several retained boundaries
retires them together. Only an exact endpoint match receives a sender
packet ID and timing sample. A partial, repeated or old ACK gets no
sample. `Repeated` describes the ACK number alone. It says nothing about
the sender's congestion control or whether an ACK was necessary.

The sample is the difference between observed capture ticks, including
any delayed ACK at the receiver. Untimed, reversed or mixed-clock
observations retain the matched packet ID without a delta. A checksum or
an observed acknowledgment provides no guarantee of delivery.

### Many independent connections

To scan many flows, supply one zeroed `Batch` per 64 connections.
Assign each TCP incarnation its own column. Pass the batch, column,
sender direction and the same arguments as `observe` to `observe_batch`.
Use `flow_index / WIDTH` for the batch and `flow_index % WIDTH` for
the column. An out-of-range column returns `Position::Invalid` and
changes no state. A reset ends only the selected column.
`pending(batch, column)` counts both senders' retained boundaries.

The single-connection `Pair` and the batch both use `update` in
[sequence.omg](sequence.omg). They differ in where they keep pending
boundaries. The single observer keeps each sender's queue together.
A batch keeps one row per queue depth, with one entry per flow. The
cell for a boundary is `depth * WIDTH + column`. Flows with shallow
queues can leave most pages of a zeroed allocation untouched. Each
sender still gets the full 64-entry capacity. To follow the hosted
path, start with [the TCP adapter](../../tools/inspect/views/events/tcp.omg).

## Payload sequence coverage

Use [coverage.omg](coverage.omg) to distinguish earlier data filling a
hole from positions already captured. Maintain a fresh `Tracker` per
sender and call `observe(@mutable sender, @segment)` on each
[sequence event](sequence.omg) in capture order, before filtering.

| Result | Meaning |
| --- | --- |
| `Measured` | `fresh + repeated` equals captured payload length. `filled` is the part of `fresh` inside earlier holes. `missing` gives the new hole total. |
| `Control` | No payload positions to measure on a pure ACK or empty reset. |
| `Unknown` | Ambiguous serial order, invalid data, inconsistent opening or closing boundary, or unavailable history after reset. |
| `Limit` | The union would need more than eight disjoint spans. |

A SYN establishes the first data position. A FIN marks the end. Neither
contributes payload bytes. With a midstream start the known extent begins
at the earliest observed position, which may move left on a late segment.
Declared data advances the upper bound, even if capture ended inside the
segment. Only captured positions enter the union. Thus later data may
fill a hole caused by snap length, reordering or a missed packet.

The tracker unwraps each sequence around the highest declared payload
edge, assuming successive displacements inside a TCP half-space. Ordinary
sequence wrap is supported. An exact half-space displacement cannot be
ordered. A capture missing a complete sequence cycle can conceal wrap,
and tuple reuse requires a new tracker. `Unknown` and `Limit` withhold
further measurements for that sender. No payload is retained or compared.
For conflicting contents use [byte reassembly](reassemble.omg).
See [tests](coverage_tests.omg) and [CLI examples](../../tools/inspect/guides/tcp.md#payload-coverage).

## TCP clocks and selective acknowledgments

[feedback.omg](feedback.omg) adds optional evidence to a sequence
observation. Keep a zeroed `History` per connection. Pass the same
direction, stamp, event and segment bytes to `observe` immediately
after each sequence update. A new incarnation needs fresh state.

* Capture intervals compare the first and previous observed packet
  times with the current time. Missing, mixed and backward clocks give
  an unknown interval. The first timed packet at the start of a flow
  has zero relative time and zero delta.
* TCP timestamps use each sender's serial counter. A forward step can
  wrap. Equal timestamps give zero and make the echo reference ambiguous.
  A half-space jump or backward step has no unsigned delta. An echo
  candidate identifies only the immediately preceding opposite-direction
  sample with equal value, provided that value was not repeated in its
  own preceding sample. No clock rate or packet delivery is inferred.
* A duplicate ACK candidate requires a repeated cumulative ACK with no
  data, no SYN, FIN or RST, unchanged sender sequence, an unchanged
  nonzero window, and observed peer data past the ACK. A sequence of
  such candidates names its initial ACK and counts from one. A repeated
  ACK on a data segment does not satisfy this rule.

For individual TCP option slices use
[selective.inspect](selective.omg). Check `malformed` before inspecting
the timestamp and SACK status. Selective blocks use raw half-open
sequence ranges. A D-SACK is a first range ending at or below the ACK
or a first above-ACK range contained by the second. The parser rejects
ambiguous, crossed, empty and otherwise overlapping blocks. It does
not verify negotiation. A reported gap counts positions between the
cumulative ACK and the closest above-ACK block. `Selective.covered`
counts positions in the union of above-ACK blocks on this segment,
excluding duplicates. A below-ACK D-SACK alone has zero coverage. This
evidence alone cannot identify missing or retransmitted packets.

See the [capture-wide examples](../../tools/inspect/guides/tcp.md#timestamps-and-selective-acks)
for reporting and [independent comparisons](../../tests/differential/#tcp-clocks-and-selective-acks).

## Packet origins for a complete stream

Use [provenance.omg](provenance.omg) alongside the strict export observer.
Pass one fresh `Index` and a nonzero packet number to `observe` in place
of the ordinary export call. Check both `!index.limited` and
`export.status(@stream)==COMPLETE` after the last packet, then look up
a zero-based byte offset with `source(@index, offset)`. Zero means no
source. This map has room for 4096 segments contributing new bytes in
one direction. Pure retransmissions take no space. A partial repeat can
overlap earlier spans, so the first contributing packet still wins.

An ordered, nonoverlapping set uses binary search. Reordering or overlap
switches to bounded capture-order lookup. Offsets refer to payload bytes
after the SYN, including across sequence wrap. They describe observation
order only and do not establish a delivery time.

The same index also records when the contiguous prefix first reaches each
exclusive end. Call `ready(@index, end)` only with a positive end and
after successful reassembly. It returns zero outside that prefix. An
out-of-order tail can have an earlier `source` than its `ready` packet.
A segment repairing the first byte can release the entire suffix at
once. The search uses the coverage bitmap already owned by the export
observer and one 32-bit prefix length per contributing segment.

## Export with payloads in external storage

Use [ranges.omg](ranges.omg) when a caller can revisit the original
capture. The [inspector](../../tools/inspect/views/large/follow.omg)
demonstrates file access. The range index itself needs no filesystem or
allocation authority.

1. Create a zeroed `Index` and caller-owned `Range` array. Call `record`
   once per observed TCP segment in capture order. Supply the absolute
   source offset of the TCP header and the same segment and declared
   length as [directional export](export.omg). Include SYN and FIN.
   The caller selects a single conversation and rejects observed resets
   in either direction even when exporting just one.
2. Call `seal` to order ranges by direction, sequence offset from the SYN
   and source offset. In-place heapsort bounds work by O(n log n).
   The array holds at most 1,048,576 payload observations including
   retransmissions. Each direction spans at most 2,147,483,647 bytes.
3. While there is no failure and `consumed < count`, call `next`.
   For a nonzero comparison length, supply both complete byte slices
   from unchanged storage to `confirm` before advancing. A different
   byte poisons the entire export. A gap is definitive after sorting.
4. Check `status` for each requested direction. Only `COMPLETE` authorizes
   reading the ranges in `[..retained]`. Call `locate` on that compact
   slice to map a direction and byte offset to an ordinal. An ordinal
   equal to the slice length means the byte is absent.

The sorted scan retains the untrimmed observation with the furthest
end in the current direction. Since each new start is at or beyond
that observation's start, a single comparison covers its entire
overlap. Only the previously unseen suffix enters the compact output.
A nested repeat can therefore be checked against bytes already
trimmed from an earlier range. See `nested_retransmissions` in
[tests.omg](tests.omg) for a conflicting suffix.

### Follow ACKs across cycles

For a long transfer with a visible return path, create one
[Cursor](coordinates.omg) alongside the range index. Use
`record_acknowledged` for **both** directions in step 1 and
`acknowledged_status` in step 4. Keep the same selected sender for
the entire index. Never mix the two recording policies. Retain the
same segment count, ordering, overlap and gap checks.

The cursor stores cumulative progress in 64-bit payload coordinates.
Its origin is the selected SYN plus one. Subsequent ACKs can advance
the origin through declared payload. Older ACKs never rewind it. An
ACK of the selected FIN closes the direction without adding a payload
byte. Both endpoints of each payload must fit within one maximum
scaled window on either side of the origin. The observer rejects an
ACK beyond the declared extent plus an observed FIN, even if later
packets could fill the gap. This model assumes no packet is delayed
by a whole sequence cycle. See [export assumptions](../../tools/inspect/guides/tcp.md#export-beyond-one-tcp-sequence-cycle).

## Receive windows

[windows.omg](windows.omg) receives the decoded TCP header, option bytes
and prior sequence evidence from [sequence.observe](sequence.omg). Start
with a fresh Pair for each conversation. Its two directions retain only
negotiation, last accepted window and sequence state. No payload is kept.

- A SYN always uses the raw window. Accept scaling after a SYN and
  matching SYN-ACK without data, with at most one shift in 0–14 per
  side. If either omits the option, both use a factor of 1. An ambiguous
  opening, duplicate option, out-of-range shift or missing handshake
  leaves scaling unknown. A raw zero still has a known size.
- A current cumulative ACK supplies the peer's receive bound. An ACK
  repeating the same acknowledgment at the expected sequence with no
  data can update the window. A stale ACK cannot move the bound.
  A one-byte zero-window probe is an observation, without a flight
  estimate. Pure ACK probes with a sequence one below the next byte
  are outside this heuristic.
- For data, measure sequence space from the peer's cumulative ACK to
  the end of observed bytes. An entirely covered retransmission preserves
  the prior extent. Exclude FIN from the length. A gap, partial overlap
  or half-space ambiguity suspends estimation until the peer acknowledges
  the observed edge. SACK blocks are not subtracted. This estimate uses
  declared lengths and says nothing about packet delivery beyond the
  capture point, the sender's congestion window or packet corruption.

### Identify idle TCP probes

Use [feedback.observe](feedback.omg) for every segment in the same
order as [sequence.observe](sequence.omg). A `keep_alive` observation
requires the complete three-way handshake, a normal sequence history,
positive windows, both observed cumulative ACKs at the opposite right
edges, and an empty ACK exactly one sequence position behind its sender.
The advertised window must be unchanged. An empty reverse ACK at the
expected sequence can then report `keep_alive_ack`.

`keep_alive_candidates` counts consecutive matching probes. On a reply
with one candidate, `keep_alive_frame` names the observed probe.
`keep_alive_delay.known` requires comparable nondecreasing capture
timestamps. Several candidates suppress the frame and delay. An
ordinary segment clears the pending candidates in both directions.
Crossed probes can therefore lack a matching reply.

The tracker stops identifying probes on FIN, reset, malformed header
or options, inconsistent ACK progress, gaps, overlaps or a repeated
opening. It skips captures starting midstream, one-byte forms and
zero-window checks. The observer does not know the endpoint's policy
or which packets arrived. See the
[trace and ambiguity tests](../../tools/inspect/guides/tcp.md#inspect-keepalives).

### Time a zero receive window

Feed each [sequence event](sequence.omg) and its capture stamp to
[stalls.observe](stalls.omg) before filtering. Keep a fresh History per
connection. The first usable zero ACK opens an interval in its sender’s
direction. Later zero advertisements increment the report count. An
observed one-byte probe increments the **other** direction’s count.
The next usable positive ACK closes that sender’s interval, even when
the ACK advances or carries data. These broader closing conditions can
apply without a standalone window update.

Ignore regressed ACKs and sequence numbers older than the latest
accepted zero report. A sender FIN, ambiguous ordering or ACK past
the observed edge abandons the affected interval. A SYN, reset or
invalid segment clears both. The two endpoint timestamps must be
present, ordered and use the same resolution and offset for a duration.
A missing time leaves the packet link intact. See the
[CLI example](../../tools/inspect/guides/tcp.md#time-a-zero-receive-window).

## Classify repeated payload

Pass the same segment through `sequence.observe`, `feedback.observe` and
`coverage.observe`. Call [repeats.classify](repeats.omg) with its segment,
coverage, `feedback.peer_ack(history, reverse)` and capture stamp.
The two senders each retain one extra ACK stamp. No payload is stored.

A fully captured segment overlapping previously observed positions can
receive a repeat label. SYN, FIN, RST and zero-window probes are excluded.
A spurious repeat needs complete overlap and a peer ACK covering the end
within the forward half of the sequence space. A fast repeat starts at
the cumulative ACK after at least two duplicate ACKs, strictly less than
20 ms after the latest one. The delay needs nondecreasing timestamps on
the same resolution and offset. The ACK frame survives uncertain timing.
See the [trace and filter example](../../tools/inspect/guides/tcp.md#find-repeated-payload-and-inspect-the-peer-ack).

## Diagnose one observation

Pass the segment, feedback, coverage, stall and repeat results for the
same frame to [diagnosis.diagnose](diagnosis.omg). The result collects
all applicable findings before display selection. Each carries a numbered
code and severity. Keep the observations alongside it for the packet
references, coverage counts, timing and options. This function has no
history of its own. See [the inspector workflow](../../tools/inspect/guides/tcp.md#diagnose-tcp-conversations).

## Select packets referenced by a segment

Call [collect](links.omg) with the four observations for a selected
packet. The numbered `Links` record can be exported independently.
Field 1 is the current frame. Fields 2 through 8 are direct references
in [schema order](../../tests/schema/segments.omg). Zero means absent.
Use capture-wide packet IDs starting at one, including across interfaces.

Supply a zeroed `Directory` and zeroed `Page` slice to `include`.
Each nonempty group of 65,536 packet numbers consumes one 8 KiB page.
The input limit is 2^32 packets. Unknown, forward and over-budget
selections fail closed. A missing optional reference simply contributes
no packet. Once `failed` is true, discard the set. After a successful
scan, keep the same storage and call `selected` in original capture order.
See [the inspector](../../tools/inspect/guides/captures.md#save-direct-tcp-references)
for the checked two-pass use of this API.
