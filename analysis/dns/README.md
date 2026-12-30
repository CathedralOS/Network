# Passive DNS correlation

`network_dns_observe` is a bounded, offline question correlator. Supply
`observe(table, event, bytes, lifetime)` with one DNS payload at a time.

* Assign each captured record a stable, unique nonzero `record_id`.
  Coalesced messages can share the completion packet ID. Retain the
  direction and message ordinal as well to distinguish them.
  `flow` is a nonzero identifier for both endpoints, transport, interface
  and capture scope together. For a stream, include connection identity.
  Set `direction` to 0 or 1 consistently for the two directions.
* Supply a nondecreasing `tick` in capture order. The positive `lifetime` is
  measured in those ticks and stored with each query. At the exact deadline
  expiry wins. Use a separate clock if capture timestamps move backwards.
* A fresh zero-initialized `Table` holds 16 outstanding observations. It
  owns their expanded names. The caller can release message bytes immediately.

The correlator accepts standard DNS operations with one complete question.
It checks the ID, opposite direction, flow, ASCII case-insensitive name,
question type and class. A matching question does not imply a valid answer,
a successful lookup or proof of endpoint state. Inspect the wire flags and
records separately. TC is distinct from a short captured question.

| Finding | Evidence |
| --- | --- |
| `QUERY` | Retained this query, including any duplicate. |
| `MATCHED` | One observed candidate was consumed. `request` is its record ID. |
| `UNMATCHED` | No candidate in retained history. One-sided captures are valid input. |
| `AMBIGUOUS` | Several candidates or recent loss. None was consumed. |
| `INCOMPLETE` | Header or question is short. Header fields survive a partial question. |
| `UNSUPPORTED` | Outside the opcode, question count or decoder budget profile. |
| `INVALID` | Invalid metadata or malformed question. Invalid metadata leaves the table unchanged. |

For a query or a unique response, `query_slot` is the one-based position
of the corresponding question in this table. All other findings have
zero. Two live questions occupy distinct slots even if they arrived in
the same packet. A matched reply consumes its slot immediately. The next
insertion can reuse a position after a reply, expiry, eviction or reset.
Keep this temporary link within its table and request lifetime. Persist
the packet and message identity separately.

`packet` is always the current record ID. `matches` and `expired` count the
valid entries in `candidates` and `expired_ids`, respectively. Both arrays
hold record IDs. `evicted` is the displaced query ID or zero. At capacity,
insertion displaces the earliest tick with ties resolved by lowest slot.
`history_lost` remains true across all flows until every evicted query has
reached its original deadline. This conservative interval prevents a
surviving candidate from becoming a unique match by eviction alone.

Run from the repository root.

```sh
omega build --compare-tests --build-dir build/dns-observe analysis/dns/build.omg
```

## Pipelined DNS over TCP

[tcp.omg](tcp.omg) consumes TCP segments with one `Direction` per side.
Use a shared `Table` for correlation. The caller supplies an observed SYN
or calls `align` with the known sequence of the first length octet before
supplying data. An unaligned capture cannot establish message boundaries.

1. Call `push(direction, packet, bytes, declared)` with a unique capture
   packet ID, TCP segment bytes and their original length from IP. The
   caller supplies the connection identity and checksum policy.
2. On `READY`, inspect `direction.frame` and `direction.message`. Read
   the latter's status separately. A complete frame can still contain a
   malformed DNS message. Message bytes start at `direction.prefix[2]`.
3. Record `source(direction, offset)` for packet ID, TCP sequence and length
   of the first contiguous run at a DNS offset. Offset zero selects the
   transaction ID, excluding the framing prefix. Repeat at the next offset
   until the field ends. A run never crosses into the next frame.
4. Call `take(direction, table, event, lifetime)` with a **logical message
   ID** in `event.record_id`. Multiple messages in one packet need distinct
   IDs. This consumes one frame and returns the correlator finding. Invalid
   event metadata leaves the frame intact. A malformed message in a frame
   with valid boundaries is consumed and reported by the correlator.
5. Call `poll` to find another buffered frame. Repeat while ready. Responses
   may arrive in a different order from requests.

`WAIT` and `GAP` allow additional input. A captured FIN beyond a gap does
not supply missing bytes. `END` reports clean EOF while `TRUNCATED` covers
a short TCP header or verified EOF partway through a frame. `CONFLICT`,
`INVALID`, `LIMIT`, `RESET`, `OUTSIDE` and `TRUNCATED` halt the direction.
The 4,096-byte TCP window holds messages up to 4,094 bytes plus prefix.
The independent [framing codec](../../protocols/dns/stream.omg) supports
the full 65,535-byte message length.

## Capture clocks

Use [timeline.omg](timeline.omg) with a fresh `Timeline` for each section
and interface clock. Supply a unique nonzero record ID in each `Stamp`, the
scoped conversation identifier, direction, DNS payload and a fixed expiry
duration in raw ticks. `duration(30, resolution)` converts 30 seconds using
the PCAPNG decimal or binary clock. Zero disables expiry for durations that
cannot fit the clock's representable tick range. Choose one lifetime for a
timeline.

The expiry clock measures elapsed ticks since the first timed observation.
Backward and untimed observations do not advance it. A timed observation
below the previous maximum sets `backward`. For a unique match, `has_delta`
requires two timed records and a nonnegative raw timestamp difference.
`delta` then preserves the exact difference in ticks, independent of the
expiry clock. A constant whole-second interface offset cancels out.
