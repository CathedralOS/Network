# Passive DNS correlation

`network_dns_observe` is a bounded, offline question correlator. Supply
`observe(table, event, bytes, lifetime)` with one DNS payload at a time.

* Assign each captured or reassembled message a unique nonzero `record_id`.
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
