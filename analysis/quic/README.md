# Passive QUIC

The [UDP adapter](../dissector/) selects UDP port 443 with a long header
and version 1, 2 or zero. This heuristic tolerates a clear fixed bit
(RFC 9287). The [wire reader](../../protocols/quic/) is independent of
ports. A signature is not a grant or proof of the protocol.

| IDs | Wire observations |
| --- | --- |
| 340–341 | Version and fixed bit |
| 342–343 | Raw v1 and v2 long-header type bits in separate fields |
| 344–345 | Destination and source connection ID lengths |
| 346–348 | Initial token length, transmitted Length and packet extent |
| 349–350 | Retry token size and offered versions |

UDP carries at most one QUIC layer here. Its header span covers the first
clear prefix. The layer covers the datagram. Additional long headers
contribute repeated fields in wire order. The derived packet extent points
to the encoded Length bytes. The Retry size points to the token bytes.
No token values, packet numbers, credentials or payloads are exported by
these fields. Packet captures themselves can contain sensitive information.

Stop at the first short header. It has no invariant packet length and its
connection ID length depends on session state. A mixed datagram reports
unsupported and preserves earlier evidence. A standalone short header does
not trigger this decoder. The contract limits evidence to 16 fields and
the walker attempts up to eight packets. Exhaustion reports limit.

Run `make check-analysis/quic` and [the independent comparison](../../tests/differential/#quic-long-headers).

## Follow connection attempts

Use [connection.omg](connection.omg) with one zeroed `History` per UDP
conversation. Keep the same section, interface, address pair, ports,
VLAN scope and timestamp resolution throughout that history.

1. Parse a long header with `wire.read(bytes, declared)` at the current
   UDP payload offset. Use the remaining declared payload length.
2. Pass the same slice and complete header to
   `observe(@mutable history, next_connection, origin, from_client, header, bytes)`.
   Assign the client direction from the known service port. Skip ambiguous
   directions. Use one-based packet and header numbers in `Origin`.
3. A `Linked` finding carries the original packet and ordinal. Increment
   the capture-wide `next_connection` only when both match the current
   origin. Retain this counter across flows. Connection zero is valid.
4. Advance by the complete header's packet extent. Stop on a short
   header, invalid length or unknown version. The
   [capture adapter](../../tools/inspect/views/events/quic.omg)
   limits work to eight long headers per datagram.

A client Initial opens an attempt keyed by version and the complete
client source ID. Both IDs must contain 1–20 bytes. A server Initial
sets the peer ID. A Retry before any other response must supply a new
source ID, and a subsequent client Initial must use that destination
before a server Initial can bind. A server Handshake needs the observed
server ID. Version Negotiation can match a unique swap of the opening IDs
across all versions, ending that attempt. These are unverified wire
observations. Exact ID reuse may be indistinguishable from continuation.

The first eight attempts fit in the history. A ninth distinct attempt
makes subsequent correlation unavailable for that flow. This avoids
claiming unique IDs after losing evidence. IDs remain in live state.
Returned findings expose packet references and timing only.
See [inspection examples and limitations](../../tools/inspect/guides/quic.md).

## Summarize one attempt

For a final report, allocate one zeroed [attempt.Summary](attempt.omg)
per assigned number. Call `attempt.append` on the matching summary for
each linked header. Pass the same position, direction and header that
went to `connection.observe`. Repeated or out-of-order capture positions,
missing openings and unrelated findings return false without changing
the summary. Capture order can include backward timestamps.

`attempt.progress` gives the furthest observed server step, from no reply
through a server Handshake. `response` keeps the first server reaction,
including Retry. `server_initial` and `handshake` keep their own positions
and elapsed times even after Retry. Adjacent client Initials contribute
one gap when both times are known and nondecreasing. Gaps include zero
for simultaneous observations. Counters saturate and the report records
any byte or header count overflow.

## Retain first-flight packets

Start with a zeroed [Flight](flight.omg) per selected attempt. Feed
`flight.retain` the original packet number, direction and type of each
linked long header. It records up to 64 distinct datagrams. Coalesced
headers point to a single packet. The first linked server Handshake or
version list closes the selection. A Retry remains provisional through
end of input, since another client Initial can follow it.

Use `connection.candidates` on a conflicting or ambiguous observation
with the **same** remaining bytes and header passed to `observe`. Call
`flight.dispute` for each possibly affected attempt. Never assign such
a packet based on the tuple alone. Also dispute linked datagrams clipped
by capture. Check `flight.status` after processing the full input. Only
`Complete` and `Retry` can be saved by the [capture adapter](../../tools/inspect/guides/quic.md#save-the-first-flight).

## Observe HTTP/3 over decrypted streams

[http3.omg](http3.omg) runs a pure (`reaches none`) RFC 9114 / RFC 9204
multi-stream HTTP/3 connection observer with Dynamic QPACK over caller-fed
QUIC `STREAM` frames. Call `ingest_stream` per decrypted `STREAM` frame and
drain events with `next_event` (metadata only) or `next_event_with_data`
(which copies `DATA` frame payloads into a caller-supplied slice with a
machine-checked `aux1 <= data_out.length && aux1 <= value` bound and emits
`EVENT_STREAM_FIN` when `FIN` arrives on a trailing empty `STREAM` frame).
