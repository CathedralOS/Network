# Save matched DNS messages

[Inspector guide](../README.md) · [DNS over TCP fields](events.md#query-dns-over-tcp-across-conversations) · [Capture output](captures.md#filtered-capture-output)

## Follow a truncated UDP answer

Run `--dns --fallback` to check whether a client retried over TCP.
This [guest trace](../../../tests/differential/dns-fallback/README.md)
contains a resolver that sets the DNS TC bit and then replies over TCP.

```sh
gzip -dc tests/differential/dns-fallback/resources.pcap.gz >build/fallback.pcap
build/inspect/inspect build/fallback.pcap --dns --fallback --where 'dns.qname=omega.invalid'
build/inspect/inspect build/fallback.pcap --decode dns 53 --tsv dns.id,dns.answer.a --where 'frame.number=8'
```

The UDP query in packet 1 receives a truncated response in packet 2.
TCP stream 0 completes its query in packet 6, 238.293 ms after packet 2.
The reply completes in packet 8, 323.721 ms after packet 1. The second
command inspects that response's address separately.

The filter sees the **UDP response packet**. All observations, including
hidden ones, contribute to correlation. The JSON Lines output has one
`dns_fallback` row per selected TC response in capture order and one
`dns_fallback_summary` at EOF. Question names and answer bodies stay
private. A four-byte DNS prefix with the ID, response flag and TC bit
is sufficient for an `invalid_udp` row.

| Field | Meaning |
| --- | --- |
| `packet`, `udp.request`, `udp.id` | Truncated response, paired question when known and UDP transaction ID |
| `tcp.stream`, `tcp.id` | Original TCP stream and independent transaction ID |
| `tcp.query`, `tcp.response` | Message completion packets. The corresponding `_start` and `_number` fields give the opening packet and ordinal per sender |
| `tcp.rcode`, `tcp.answers` | Reply header result code and declared answer count |
| `tcp.response_state` | Final responder stream state. With `no_reply`, distinguish `partial` framing from an `open` sender without a complete answer |
| `retry`, `elapsed` | Seconds from TC to completed TCP query and from first UDP query to completed TCP reply |
| `udp.time_ticks`, `retry_ticks`, `tcp.time_ticks`, `elapsed_ticks` | Exact intervals on this interface's clock. The first three sum to the last when all clocks are usable |

A candidate must have one valid question, a unique UDP pair and a later
TCP query on the same section, interface, device, VLAN stack, IP family,
client IP and resolver IP. Both transports use server port 53. The query
type, class and case-insensitive name must match. Client ports and IDs
can change. The TCP message must start after the TC packet and complete
less than 30 seconds later. Within the TCP stream a separate pairing
check links its reply. Timing uses completion packets. A missing or
backward final timestamp omits the affected durations.

| Status | Interpretation |
| --- | --- |
| `answered`, `tcp_truncated` | Linked TCP response without or with TC. Check the result code independently |
| `no_retry`, `no_reply` | No eligible observed TCP query or no paired reply yet |
| `invalid_udp`, `invalid_tcp` | The observed response failed DNS validation |
| `unpaired_udp`, `ambiguous_udp` | Missing unique UDP origin |
| `ambiguous_retry`, `ambiguous_tcp` | Competing TC candidates or a disputed TCP reply |
| `late`, `untimed`, `backward` | The query missed the window or a required clock failed |

The result is passive evidence of a possible retry. Packet loss,
unobserved queries and shared addresses limit attribution. Review the
summary for framing gaps, partial data, midstream starts and overlaps.
The strict [TCP decoder](events.md#query-dns-over-tcp-across-conversations)
requires in-order traffic. The command accepts a pipe and buffers up to
256 TC replies, 32 UDP interface histories and 4,096 conversations.
A tracker eviction or budget failure returns exit 4 before reporting.

## Save the UDP and TCP exchange together

Use the same selection as the JSON report. Add `--capture-exchanges`
after `--fallback` to save both UDP datagrams and the payload segments
carrying the matched TCP question and reply.

```sh
gzip -dc tests/differential/dns-fallback/truncated.pcap.gz >build/fallback.pcap
build/inspect/inspect build/fallback.pcap --dns --fallback --where 'frame.number=2'
build/inspect/inspect build/fallback.pcap --dns --fallback --capture-exchanges --where 'frame.number=2' >build/retry.pcap
tshark -n -2 -r build/retry.pcap -Y dns -T fields -e frame.number -e dns.flags.truncated
```

In this fixture the TCP reply is a complete length-prefixed message
with TC set again. The output retains original packets 1, 2, 6, 8 and 9.
TShark reports the complete TCP reply on output packet 5. SYN and ACK-only
packets stay out. Reopening this subset with an inspector that requires
a SYN cannot reconstruct the full connection. Shared segments may
contain unrelated data, names and addresses. Protect the output.

Every selected chain must have status `answered` or `tcp_truncated`,
a complete original UDP datagram and unambiguous TCP direction.
A readable question in a partially captured datagram may suffice for
timing evidence but fails export. Any incomplete selection returns
19 before writing a header. With no matches, only the usual capture
metadata remains. The [two-pass verification and metadata policy](captures.md#save-whole-flows-matching-an-event)
applies. Use a stable seekable source and check the exit code before
using the result.

## DNS over UDP

Use `--dns --capture-exchanges` with ordinary packet fields on a seekable
file. Match the IPv6 answer in packet 16 and save its original query
from packet 15 as well.

```sh
build/inspect/inspect tests/differential/joins.pcap --dns --capture-exchanges --where 'frame.number=16' >build/ipv6-dns.pcap
build/inspect/inspect build/ipv6-dns.pcap --dns
```

The unfiltered file contains an orphan reply at packet 11. Selecting
that reply, or asking for every exchange in this capture, returns 19.
The filter sees original packet and stream numbers. Opening the subset
assigns new ones. Each selected datagram retains its entire payload.

Only UDP port 53 is considered. The inspector skips multicast DNS on
port 5353 and does not reconstruct fragmented datagrams. Question
history is separate for each interface and resets on section changes.
Questions expire after 30 seconds on the interface clock. An expired
question selected by the filter remains unresolved even if a new query
reuses its slot and ID.

UDP mode maps 17,883,136 bytes on Linux x86-64 for the read window,
verification, shared protocol state and 131,072 ranges. Its additional [flow index](filters.md#size-the-flow-index)
tracks all recognized TCP and UDP conversations in input order. Use
`--flows N` before `--where` to increase the default 4,096 entries.
The command fails before output if that index or the 16 live questions
per interface are exhausted.

## DNS over TCP

Use `--decode dns PORT --capture-exchanges` on a stable, seekable
capture. A match on either a question or its unique reply selects both
messages, including the length prefix and every contributing TCP payload
packet. Try the two requests in this fixture.

```sh
file=tests/differential/tcp-dns.pcap
build/inspect/inspect "$file" --decode dns 53 --tsv dns.id,dns.qtype,dns.tcp.start_packet,dns.response_to
build/inspect/inspect "$file" --decode dns 53 --capture-exchanges --where 'dns.id=45057' >build/first.pcap
build/inspect/inspect "$file" --decode dns 53 --capture-exchanges --where 'dns.id=45058' >build/second.pcap
tshark -n -r build/second.pcap -T fields -e frame.time_epoch -e tcp.len
```

Both questions complete in packet 4. The second reply arrives first.

| Selection | Original packets | Reason |
| --- | --- | --- |
| `dns.id=45057` | 3, 4, 5, 6 | A one-byte prefix and a split response |
| `dns.id=45058` | 4, 5 | Both messages complete in their starting packets |
| `dns.response_to=4` | 3, 4, 5, 6 | Both replies point to the same completion packet |

**A shared packet includes all its data.** Packet 4 also holds the end of
the first question, and packet 5 begins its reply. Each packet appears
once in input order. Separate ACKs and handshake packets are omitted.
Use [whole flows](captures.md#save-whole-flows-matching-an-event) if a
reader needs those packets or adjacent bytes for framing.

## Pairing and limits

The [correlator](../../../analysis/dns/) checks transport identity, opposite
direction, DNS ID, question type, class and case-insensitive name.
A reused ID can still identify different questions. Two identical live
questions leave an ambiguous response. Capture filters run after
correlation, so hiding one candidate cannot create a unique reply.

Exit 19 means a selected message lacks a complete, uniquely matched
counterpart or is invalid. No output is written in that case. An
unselected incomplete exchange does not suppress a valid selected
pair. An unobserved or undecodable message cannot match. Check the
[decoder summary](events.md#query-dns-over-tcp-across-conversations)
before exporting.

The [two scans](captures.md#save-whole-flows-matching-an-event) retain the
usual metadata and verify each read. Each index records up to 131,072
ranges for queries and selected replies. The TCP version reserves
another 4,853,760 mapped bytes on Linux x86-64. Flow, decoder, history or range exhaustion
fails with code 4 before any output. A changed input can leave a verified
prefix with exit 18.
