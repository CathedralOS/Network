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
