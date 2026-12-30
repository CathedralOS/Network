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

The capture scan tracks 4,096 conversations across the input. Each UDP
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
