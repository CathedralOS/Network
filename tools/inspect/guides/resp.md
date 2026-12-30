# Inspect RESP2 messages

[Inspector guide](../README.md) · [Decoder](../../../analysis/resp/) · [Peer recording](../../../tests/differential/resp/)

Select the known cleartext service port. The first command below reads
the isolated loopback example. The second selects replies containing
a null or an error, including those nested inside an array.

```sh
gzip -dc tests/differential/resp/redis.pcap.gz >build/redis.pcap
build/inspect/inspect build/redis.pcap --decode resp 16379 --where 'resp.client=0 && (resp.nulls>0 || resp.errors>0)'
build/inspect/inspect build/redis.pcap --decode resp 16379 --tsv tcp.stream,resp.number,resp.start_packet,resp.type,resp.bulk_bytes --where 'resp.client=1'
build/inspect/inspect build/redis.pcap --decode resp 16379 --values resp.type
```

## Find the message boundaries

Each `resp` row represents one complete top-level command array or
server value. The row's `packet` and packet predicates refer to the frame
carrying its last byte. In the recording, the first PING starts in
packet 4 and finishes in packet 6. Nine other commands finish there.
The ninth reply in packet 8 carries a nested array and one null.

| Fields | Meaning |
| --- | --- |
| `resp.client` | 1 toward the selected service, 0 from it |
| `resp.start_packet`, `resp.offset` | Original first packet and zero-based byte offset within the sending direction |
| `resp.number`, `resp.length` | One-based ordinal in that direction and total message bytes including framing |
| `resp.type` | Top-level ASCII marker. 42 array, 43 simple string, 45 error, 36 bulk string, 58 integer |
| `resp.array.length`, `resp.bulk_string.length` | Child count or binary payload size of the non-null top-level value |
| `resp.string.length`, `resp.error.length` | Simple string or error content bytes excluding marker and CRLF |
| `resp.null` | Present with value 1 for an absent top-level array or bulk string |
| `resp.items`, `resp.depth` | Total tokens including array headers, deepest nesting starting at zero |
| `resp.bulks`, `resp.bulk_bytes` | Count and total bytes of non-null bulk strings across all levels |
| `resp.nulls`, `resp.errors` | Null and error counts including nested items |

`resp_summary` counts commands and server messages before filtering.
The decoder tracks each sender independently. Server messages may be
unsolicited. An equal ordinal does not establish a transaction match.
Check `partial`, `gap`, `overlap`, `reset` and the other terminal
states before relying on counts. A sender with an unknown start,
malformed input or unverified overlap stops producing messages.
[Recent retransmissions](events.md#check-recent-retransmissions) are
checked before decoding. Equal source and destination ports have
unknown direction and count as unsupported.

The [RESP2 limits](../../../protocols/resp/) apply to each message.
The capture scanner admits 4,096 conversations. The profile excludes
RESP3, inline commands and encrypted traffic.
`--interval` counts complete events and distinct completion packets separately.

Use [`--expert`](diagnostics.md#locate-a-failed-resp2-command-or-git-packet-line)
to distinguish a malformed command from a correctly framed server error.

## Replay reordered segments

Choose the first packet of a closed connection for [sequence-ordered
replay](events.md#replay-complete-resp2-messages-and-git-packet-lines).
The example selects the nested reply and reports completion packet 8,
reply 9, one null and five tokens.

```sh
build/inspect/inspect build/redis.pcap --follow 1 --large --decode resp --tsv resp.number,resp.nulls,resp.items --where 'resp.client=0 && resp.depth=2'
```

A bulk string can span many packets, up to 8 MiB. Each message can
occupy 16 MiB including all framing, with up to 16 nested arrays,
65,535 children per array and 65,535 bytes per line. The
[large Redis check](../../../tests/differential/resp/#exercise-the-bulk-string-limit)
sends an 8 MiB value and confirms the stored length.

## Protect captured data

Default reports contain structural metadata. They omit commands,
arguments, keys, values and error text. Sizes and timing still reveal
usage patterns. Explicit byte projection and
[packet or flow export](captures.md#save-packets-that-complete-matching-events)
may disclose credentials and unrelated messages. `--capture` includes
only completion packets. Use `--capture-flows` on a stable file to save
the surrounding connection, including the start of split messages.
