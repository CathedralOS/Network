# Decode out-of-order TCP traffic

[Inspector](../README.md) · [Application queries](events.md) · [TCP evidence](tcp.md) · [Complete flow replay](events.md#replay-a-complete-flow)

A one-pass application scan normally stops a sender at a sequence gap.
Use `--reorder` to wait for the missing bytes instead. By default the
scan requires a captured SYN for each payload direction. For a rotated
capture, [explicit midstream decoding](events.md#start-without-a-captured-handshake)
can begin at a visible HTTP/1, DNS or TLS boundary. Neither mode treats
an ACK, clock or parser guess as the missing data.

## See a request arrive out of order

The [comparison](../../../tests/differential/reorder.mk) moves the third
request segment ahead of the second in both guest recordings, leaving
the frame bytes unchanged. Run from the Network root after `make inspect`.

```sh
make -f tests/differential/Makefile reordered-payload
capture=build/differential/reorder/reordered-4
build/inspect/inspect "$capture" --decode http 18184 --reorder --where 'tcp.stream=1'
```

In this capture, frame 28 starts the GET. Frame 30 contains the last
32 bytes while the middle 32 are missing. When frame 31 supplies those
bytes, the inspector can parse the GET and report it once.

| Evidence | Value | Meaning |
| --- | ---: | --- |
| `http.start_packet` | 28 | Delivery of the request begins |
| `packet` | 31 | The request becomes decidable |
| `reorder_source` | 30 | The released suffix completing this event came from this earlier frame |
| `http.request_in` on the reply | 31 | The response links to the completed request |

Packet predicates, packet fields, message links, clocks and intervals use
the **delivery frame**. For example, `--where frame.number=30` selects no
events here. `--where frame.number=31` selects the GET. Several events
can complete on one delivery frame. A start field can also refer to a
delivery that released earlier data. The optional JSON `reorder_source`
identifies the queued segment processed at completion. It does not list
every segment contributing to a message. An in-order retransmission
covering the whole queued segment has no such link.

## Combine options

Add `--reorder` after any event projection or aggregation and before
`--decoders`, `--flows` or `--where`. It applies to single-profile TCP applications
including `web` with its two HTTP versions. Decoder, value, grouping and
[flow limits](events.md#inspect-services-in-busy-captures) remain separate.

```sh
build/inspect/inspect "$capture" --decode http 18184 --tsv tcp.stream,http.request.method,http.response.code --reorder --flows 8192
build/inspect/inspect build/differential/reorder/dns --decode dns 53 --interval 1 --reorder
```

The DNS example has two questions in one queued segment. Both become
complete at packet 4, so the interval reports two events and one packet.
For an ordered, independently verified full TCP direction, use
[large replay](events.md#replay-a-complete-flow). It reads a seekable
file and keeps the original packet supplying each final byte.

## Mix services in capture order

A [timeline](timeline.md) with a TCP binding also accepts `--reorder`.
Use it after `--stats` or `--interval SECONDS` and before `--decoders`,
`--flows` or `--where`. Each [decoder group](busy.md) has 128 queue slots. UDP traffic
such as DNS datagrams or QUIC headers bypasses the queue.

```sh
make -f tests/differential/Makefile reordered-timeline
capture=build/differential/reorder/reordered-4
build/inspect/inspect "$capture" --timeline dns:53,web:18184 --reorder \
  --where 'frame.number=31' >request.jsonl
build/inspect/inspect "$capture" --timeline dns:53,web:18184 --reorder \
  --where 'tcp.stream=1 && frame.number>31' >reply.jsonl
```

The exported request names the earlier suffix with `reorder_source=30`
even though the packet predicate excludes frame 30. The reply retains
`web.request_in=31` even though the second filter excludes that request.
Both files refer to original capture numbers. Neither includes missing
source frames, raw request bytes or the URL.

A TCP control row stays with the physical frame carrying SYN, FIN or RST.
If a FIN accompanies future data, the timeline can show it before the
message becomes available. A second physical FIN has its own row.
Releasing the buffered payload never repeats that control. Packet and
byte statistics count each selected capture frame once. Message totals
and intervals count completions on their delivery frames.

[Saving whole flows](captures.md#save-whole-flows-matching-an-event)
from a TCP application or a [timeline](timeline.md#save-flows-behind-matching-events)
accepts `--reorder` and checks all queues before writing a header.
The flag is unavailable on `--tcp`, UDP-only service lists, standalone
QUIC reports, DNS fallback, `--follow`, other binary capture exports
and direct object exports.
Reordering acts within a sender. Replies received before evidence of
their request may still lack a match. A parser can still reject an
invalid or unsupported application message.

## Check the result

A [shared queue](../../../analysis/streams/README.md#hold-out-of-order-segments)
holds 128 complete future segments per decoder group, up to 65,535
payload bytes each. Missing tails of truncated packets cannot enter
the queue. The scan reserves about 8 MiB per group beyond the
[recent-byte history](events.md#check-recent-retransmissions).
No packet can evict another connection's queued bytes. The
[streaming test](../../../tests/differential/reorder.awk) measured 3,072
KiB peak RSS for 4,096 successive holds and releases, and 11,008 KiB when
128 full IPv4 payloads were pending at EOF. GNU time measured one Linux
x86-64 run with a 3 MiB stack and a packet filter.

| Summary fields | Meaning |
| --- | --- |
| `reorder_held`, `reorder_peak` | Cumulative admissions and maximum simultaneous entries |
| `reorder_released`, `reorder_duplicates` | Releases with new bytes or FIN, and fully covered incoming or queued records |
| `reorder_pending`, `reorder_first_pending` | Outstanding records at EOF and the earliest source packet |
| `reorder_discarded` | Queued records lost to reset, a disputed connection or a storage limit |
| `reorder_conflicts`, `reorder_first_conflict`, `reorder_disputed_source` | Disagreements with queued bytes or FIN boundaries and the first pair of packet numbers |
| `reorder_first_failure` | First failure after ordinary sequence or [retransmission checks](events.md#check-recent-retransmissions) |
| `reorder_limits`, `reorder_first_limit` | Queue or sequence-space limits and first affected packet |

Disputed overlaps stop both sides before decoding the disputed suffix.
Later contradictions cannot retract earlier rows. Check the terminal
summary and exit code, including for TSV where there is no summary.
Unresolved gaps, discarded entries or failed sequence checks return 9.
Queue limits return 4. Earlier rows may already have reached stdout.
