# Diagnose application streams

[Inspector](../README.md) · [Event profiles](events.md) · [Exit codes](../README.md#exit-codes)

Choose the protocol you would normally decode. Add `--expert` to
locate failures with original packet and stream numbers. This view
reads TCP data in capture order. It works with `http`, `http2`, `tls`,
`dns`, [RESP2](resp.md), [Git v2](git.md) and [mixed HTTP](web.md#locate-failed-messages). Use
`inspect --filters` to discover the `profiles` associated with each
`stream.*` field.

## Find rejected TLS handshakes

These commands read an OpenSSL recording from loopback. They need only
the regular inspector and gzip.

```sh
make inspect
gzip -dc tests/differential/tls-controls.pcap.gz >build/rejected.pcap
build/inspect/inspect build/rejected.pcap --decode tls 18444 --expert
build/inspect/inspect build/rejected.pcap --decode tls 18444 --expert \
    --tsv tcp.stream,stream.from_client,stream.issue,stream.detail \
    --where 'tls.alert_message.fatal=true'
```

Frames 6, 16 and 28 carry alert descriptions 70 (protocol version),
120 (no application protocol) and 48 (unknown CA). The first two
originate at the server. The last comes from the client. Only visible
alerts are considered. Protected records stay opaque. Routine
`close_notify` warnings are silent. Certificate diagnostics concern the
visible list structure. They do not evaluate identity or trust.

## Locate ambiguous DNS replies

The Unbound recording uses one transaction ID for four pipelined
queries. The first two questions are distinct. Two copies of the
same question are pending on the next stream. Both matching replies
have two plausible requests. Neither receives a `dns.response_to`.

```sh
gzip -dc tests/differential/dns-peer.pcap.gz >build/duplicate.pcap
build/inspect/inspect build/duplicate.pcap --decode dns 30953 --expert \
    --tsv tcp.stream,dns.id,dns.tcp.matches,stream.issue \
    --where 'dns.qname=c.fixture.test && dns.tcp.matches>1'
build/inspect/inspect build/duplicate.pcap --decode dns 30953 --expert \
    --values stream.issue
```

The first command selects frames 20 and 22. The second counts two
instances of code 27. Ambiguity can also follow incomplete query
history. Check `dns.tcp.history_lost` before assuming duplicate traffic.
For UDP and retries across transports, see
[DNS timing](statistics.md#dns-questions-and-response-times).

## Locate a failed RESP2 command or Git packet line

The Redis recording contains a valid PING followed by a GET with an
invalid bulk length. The server sends a well-framed RESP2 error in
packet 9. The framing failure is on the client side, in packet 8.

```sh
gzip -dc tests/differential/resp/invalid.pcap.gz >build/invalid.pcap
build/inspect/inspect build/invalid.pcap --decode resp 16379 --expert \
    --tsv stream.issue,stream.start_in,stream.detail \
    --where 'stream.from_client && stream.invalid'
```

The row is `8 7 4 14`. Issue 7 means invalid framing. The failed command
starts in packet 4 at byte 14 of the client stream, just after PING.
For both `resp` and `git`, `stream.detail` is the **zero-based starting
offset** of the interrupted message in that direction. The decoder
does not locate the precise offending byte. A transport failure between
messages has neither `stream.start_in` nor `stream.detail`.

Each finding stops one sender. Counts in the summary still include
completed messages from both directions. Both profiles allow packet,
flow and `stream.*` fields for findings. A rejected message has no
completed `resp.*` or `git.*` fields, so these predicates and columns
are unavailable in expert mode. Equal service and client ports prevent
direction assignment and count as unsupported in the summary only.
For [ordered replay](events.md#replay-complete-resp2-messages-and-git-packet-lines)
use a complete, unchanged file without `--expert`.

## Interpret the evidence

The [transport and HTTP codes](web.md#locate-failed-messages) cover
sequence gaps, uncertain and conflicting repeats, framing errors and
HTTP/2 stream failures. With `--decode http2`, use `http2.streamid`
and `http2.request_in` for direct HTTP/2 evidence. The mixed profile
uses `web.exchange_id` and `web.request_in`. With `--decode http`,
a malformed HTTP/1.1 response can have a `stream.start_in` well
before the packet where the decoder finally rejects it.

Each row has a numeric `stream.issue`. JSON also gives its name in
`issue`. The following additional [codes](../../../analysis/streams/diagnosis.omg)
describe complete TLS records and DNS messages. They leave the
outer framing active (`stream.terminal=false`).

| Code | Issue | Evidence |
| --- | --- | --- |
| 19 | `tls_fatal_alert` | Wire description in `stream.detail` |
| 20 | `tls_control_error` | Malformed visible control |
| 21 | `tls_hello_error` | Malformed initial handshake |
| 22 | `tls_hello_limit` | Handshake inspection budget |
| 23 | `tls_certificate_error` | Malformed certificate list |
| 24 | `tls_certificate_limit` | Certificate list budget |
| 25 | `dns_message_error` | Incomplete or malformed DNS inside a complete TCP envelope |
| 26 | `dns_message_limit` | DNS field budget |
| 27 | `dns_ambiguous` | Multiple possible requests or uncertain history |
| 28 | `dns_unmatched` | No matching request observed |
| 29 | `dns_history_limit` | Missing queue or evicted outstanding question |

A terminal finding stops one sender. It carries no fields from a
previously completed message, even when both occur in the same
packet. A FIN can prove an incomplete record. A file ending while
a record is in progress contributes to `partial` in the summary only.
Use `stream.terminal=true` to select all sender failures, or the
presence of `stream.invalid` or `stream.limit` for specific categories.
The final JSON row reports all `findings` before filtering and the
number `selected` by your predicate. TSV omits summary rows.

Findings do not expose application strings or message bodies.
Host, path and SNI columns and predicates are unavailable in this
mode. A DNS message finding can use message-relative DNS fields,
including an explicit name predicate. Treat packet fields and
any explicitly requested raw bytes as sensitive.

Run `make -f tests/differential/stream-expert.mk` for the
[peer comparisons](../../../tests/differential/stream-expert.mk)
and [boundary cases](../../../tests/differential/stream-expert.awk).
