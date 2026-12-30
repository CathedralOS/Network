# Match QUIC connection attempts

[Inspector guide](../README.md) · [Packet fields](packets.md#quic-long-headers) · [Correlation rules](../../../analysis/quic/#follow-connection-attempts)

Select a UDP service port explicitly. The inspector reads clear long
headers in capture order and keeps the position of each coalesced header
within its datagram. Run these examples from the Network root.

```sh
make inspect
build/inspect/inspect tests/differential/quic.pcap --decode quic 443 --latency --by quic.long.version
build/inspect/inspect tests/differential/quic.pcap --decode quic 443 --tsv udp.stream,quic.connection.number,quic.initial_in,quic.long.index,quic.long.offset,quic.handshake_time --where quic.first_handshake
```

The capture contains two attempts. Packet 2 carries both the first
server Initial and a Handshake for the v1 attempt in packet 1. The
Handshake is the second long header and starts at UDP payload offset
176. Packet 9 does the same for v2. First responses took 2.051 ms and
1.137 ms respectively.

## Summarize each attempt

```sh
build/inspect/inspect tests/differential/quic.pcap --decode quic 443 --attempts
build/inspect/inspect tests/differential/quic.pcap --decode quic 443 --attempts --where 'udp.stream=1 && quic.first_handshake'
```

At EOF, `--attempts` writes one `quic_attempt` row per selected opening,
in opening order. The second command selects one header at packet 9.
Its row includes all five linked long headers on frames 8–10, 1,399
client bytes and 912 server bytes. The predicate runs on each header.
A match anywhere includes the whole attempt. `matching_headers` counts
the matches. The final `quic_summary` also counts `selected_attempts` and
`selected_unlinked`. Conflicts and ambiguous events cannot select a row.

- `status` is the furthest observed server step. Values are `unanswered`,
  `version_list`, `retry`, `server_initial` or `server_handshake`.
  `response_kind` always identifies the first response when one was
  observed. A Retry and a later server Initial have distinct packet
  references and durations. `quic.long.version` comes from the opening.
- `long_headers`, `packets`, `client_bytes` and `server_bytes` count
  linked headers, distinct capture frames and full long-header packet
  extents in each direction. UDP headers and short tails are excluded.
  `last` and `last_index` mark the final linked header. Check `saturated`
  for counter overflow.
- `client_initials` and `last_client_initial` identify repeated attempts
  within the same observed connection number. `min_gap` and `max_gap`
  give elapsed seconds between adjacent client Initials. `timed_gaps`
  excludes pairs with missing or reversed clocks. `untimed` counts linked
  packets without timestamps. `reversed` counts backward steps between
  adjacent timed packets. Tick strings preserve exact clock values.

Only this option retains a summary for each of up to 32,768 attempts.
It supports pipes and emits no rows when the scan exhausts its history.
The [capacity test](../../../tests/differential/quic-flight.mk) fills
every slot under a 4 MiB stack. A local x86-64 run used about 22 MiB
peak resident memory.

## Compare previous DNS answers

Use `--joins --quic PORT` to ask which observed DNS answers could
explain each opening client Initial. Several connections can use the
same UDP socket. A [packet predicate](filters.md) selects the Initial
packet, independently of the UDP stream's first packet. Coalesced
Initials share the packet selection. The ordinary [attempt
view](#summarize-each-attempt) also supports event predicates.

```sh
make -f tests/differential/Makefile quic-joins
build/inspect/inspect build/differential/joins-quic.pcap --joins --quic 8443 --where 'udp.stream=1'
gzip -dc tests/differential/quic-paths.pcap.gz | build/inspect/inspect /dev/stdin --joins --quic 35448
```

Each `dns_quic` row retains the original connection number, UDP stream,
Initial packet and header ordinal, first reaction, server Initial and
Handshake. The nested `dns` object preserves [live and rejected
candidates](joins.md#read-a-row) at the opening. `reply_to_initial_ticks`
uses the reply clock. `query_to_response_ticks` uses that same clock and
requires one live candidate, comparable times and a timed first response.
A Retry counts as that first reaction. The basis is address matching
only. There is no hostname confirmation, decryption or claim that the
client used any particular DNS answer.

In the generated example, connection zero opens at packet 3 with one
matching reply. Retry 4 precedes a second DNS answer at 6. Connection
one opens at 7 on the same tuple and sees both candidates. The first
row stays unchanged when the client follows the original Retry on packet
10. A competing Retry and an Initial following it are conflicts. A
version list at 19 matches two attempts and stays unassigned.

The final `dns_quic_summary` reports the selected count alongside counters
for **all** observations on that port. `first_conflict`, `first_ambiguous`
and `first_unmatched` identify the first disputed packet of each kind.
`short_only_flows` counts tuples with short-header evidence and no
observed long header. `first_short_only` identifies the earliest such
packet. Encrypted NEW_CONNECTION_ID and path validation frames are
unavailable here. A source change and a short header cannot establish
which connection moved. A new Initial after a tuple change is evaluated
independently. The [private peer example](../../../tests/differential/#shared-quic-ports-and-path-changes)
shows eight observed attempts on two shared tuples, and six more
attempts with six short-only tuples on the handoff port.

Storage is separate from TCP joins. A zeroed workspace reserves one
attempt summary and DNS snapshot for each of at most 32,768 openings,
plus the ordinary [DNS history limits](joins.md#account-for-gaps).
An omitted reference, lost conversation or exhausted QUIC profile
sets exit 4. Use JSON Lines for this report.

## Save the first flight

Review `evidence_packets` on a join row, then select the original
Initial by frame number. The following example keeps four packets from
one of four interleaved attempts on a shared socket.

```sh
gzip -dc tests/differential/quic-paths.pcap.gz >build/paths.pcap
build/inspect/inspect build/paths.pcap --joins --quic 35448 --where 'frame.number=3'
build/inspect/inspect build/paths.pcap --joins --quic 35448 --capture --where 'frame.number=3' >build/first-flight.pcap
```

**Treat the output as sensitive.** It includes unmodified datagrams,
all live and rejected DNS query and reply references, and capture
metadata under the [join replay policy](joins.md#save-the-referenced-packets).
Each linked datagram appears once through the first server Handshake
or version list. Other headers sharing the packet, including a final
short header, stay intact. Standalone short headers, handoffs visible
only on short headers and unrelated attempts stay out. Missing DNS is
allowed. The JSON packet list covers QUIC frames only. Consult `dns`
for the remaining packet numbers. All numbers refer to the input.

| `evidence` | Export policy |
| --- | --- |
| `complete` | Save through the first linked server Handshake or version list |
| `retry` | Save through the Retry when no linked continuation follows |
| `missing` | Refuse an unanswered Initial or an Initial reply without a Handshake |
| `disputed` | Refuse affected attempts. `disputed_packet` identifies the first ID or state conflict, ambiguous reply or clipped linked datagram |
| `limit` | Refuse when the first flight needs more than 64 distinct datagrams |

The exporter checks the entire selection before its first write. Any
missing or disputed flight stops the batch with exit 9. Resource
exhaustion stops it with exit 4. The packet lists reserve about 17 MiB
of additional virtual space for QUIC joins. Latency reports skip
collection. The capture must be seekable and stable during replay.


## Compare QUIC service phases

Add `--latency` to compare the selected Initials on a common clock.
Group by an original packet field with `--by FIELD`. For example, these
two UDP streams each carry four separate HTTP/3 attempts.

```sh
gzip -dc tests/differential/quic-paths.pcap.gz | build/inspect/inspect /dev/stdin --joins --quic 35448 --latency --by udp.stream
```

| Metric | Starts at | Ends at |
| --- | --- | --- |
| `dns.time` | DNS question | DNS answer |
| `join.reply_to_initial` | DNS answer | Opening client Initial |
| `quic.time` | Opening client Initial | First reaction, including Retry or version list |
| `quic.server_initial_time` | Opening client Initial | First server Initial |
| `quic.handshake_time` | Opening client Initial | First server Handshake |
| `join.query_to_response` | DNS question | First reaction |

Every selected attempt contributes a sample or one missing value to each
metric. The summary counts short-only flows separately. Those flows
cannot provide a client Initial. DNS phases require one unambiguous
live address match. Repeated use of an answer counts that lookup
once per applicable attempt. Timings for absent responses stay missing,
including after a Retry with no further progress. The visible Handshake
header does not demonstrate successful authentication.

The [phase group rules](joins.md#group-phases-by-an-opening-packet-field)
apply using the first Initial packet in place of the TCP opening.
For a capture-wide clock comparison, read the global
[percentile bounds](statistics.md#read-the-histogram) in seconds.
Packet numbers in the bounds refer to the original capture.

## Find incomplete or conflicting attempts

```sh
gzip -dc tests/differential/quic-flight.pcap.gz >build/doq.pcap
build/inspect/inspect build/doq.pcap --decode quic 18853 --where 'quic.conflict || quic.unmatched'
build/inspect/inspect build/doq.pcap --decode quic 18854 --tsv udp.stream,quic.long.kind,quic.initial_in,quic.response_in,quic.handshake_in
build/inspect/inspect build/doq.pcap --decode quic 18855
```

The [isolated peer trace](../../../tests/differential/#quic-connection-attempts)
contains repeated server Initials with a different source ID after a
peer ID was already bound. Those headers stay unlinked. Port 18854 has
an Initial reply but no visible server Handshake. Port 18855 shows a
client Initial and no visible reply. Capture loss can produce similar
evidence.

## Read a row

`quic_long` describes one long header. The closing `quic_summary`
counts observations before filtering and reports `selected` separately.
Use `--filters` to enumerate fields in scope `quic`. A bare flag selects
rows where that flag is present.

| Field | Meaning |
| --- | --- |
| `udp.stream`, `flow.first`, `flow.reverse` | Original UDP conversation, first frame and direction relative to its first sender |
| `quic.long.client` | 1 toward the chosen port, 0 from it. Absent for equal ports |
| `quic.long.index`, `quic.long.offset` | One-based position in the datagram and zero-based byte offset from the UDP payload start |
| `quic.long.status` | 1 complete, 2 truncated, 3 invalid, 4 unsupported |
| `quic.long.version`, `quic.long.kind` | Unsigned wire version and common type code. 1 Initial, 2 0-RTT, 3 Handshake, 4 Retry, 5 Version Negotiation |
| `quic.long.wire_length` | Full packet extent including the long header |
| `quic.long.dcil`, `quic.long.scil`, `quic.long.token_length`, `quic.long.offers` | Destination, source and token lengths in bytes, count of versions offered |
| `quic.connection.number`, `quic.initial_in`, `quic.initial_index` | Zero-based attempt in this scan and originating packet and header position |
| `quic.initial_again` | Further client Initial for a linked attempt, including after Retry |
| `quic.retry_in`, `quic.response_in`, `quic.handshake_in` | First linked Retry, server response and server Handshake seen so far |
| `quic.first_response`, `quic.first_handshake` | First linked server Initial, Retry or Version Negotiation, and independently the first linked server Handshake |
| `quic.time`, `quic.handshake_time` | Elapsed seconds from client Initial on the respective first event. Append `_ticks` for integer interface ticks |
| `quic.time_reversed` | Earlier clock than the opening frame. Reversed or missing time suppresses the duration |
| `quic.unmatched`, `quic.ambiguous`, `quic.conflict` | No opening, uncertain direction or several openings, or ID or state mismatch |
| `quic.no_identifier`, `quic.history_lost` | Missing usable ID or exhausted per-flow history |

[Packet fields](packets.md#quic-long-headers) in the same expression apply
to the whole frame. Use `quic.long.version` for the current header even on
a custom port. `--latency` samples only the first response. Use
`--values`, `--interval` or `--tsv` for the other observations.

## Scope and limits

The capture scan tracks 4,096 conversations by default. Increase the
[flow and decoder limits](busy.md) for header reports and whole-flow
export. The deferred `--attempts` list keeps its original limits. Each UDP
flow can open eight attempts. A ninth disables further association on
that flow. Each datagram can contain up to eight inspected long headers.
Check the summary and exit code 4 for exhausted budgets. A short header
stops the walk and increments `short_headers` once. Its extent is unknown.

These observations cannot establish negotiated protocol, handshake
success, retransmission, migration, authentication or refusal cause.
No packet numbers, raw IDs, tokens or protected contents appear in event
JSON. [Binary capture output](captures.md#save-whole-flows-matching-an-event)
includes original bytes. `--capture` writes each matching datagram once.
`--capture-flows` also includes all recognized traffic on its UDP
conversation, even short headers and unrelated attempts. Handle both
outputs as sensitive.
