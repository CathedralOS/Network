# Save matched DNS messages

[Inspector guide](../README.md) · [DNS over TCP fields](events.md#query-dns-over-tcp-across-conversations) · [Capture output](captures.md#filtered-capture-output)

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
usual metadata and verify each read. The TCP index records up to 131,072
ranges for queries and selected replies. It reserves another 4,853,760
mapped bytes on Linux x86-64. Flow, decoder, history or range exhaustion
fails with code 4 before any output. A changed input can leave a verified
prefix with exit 18.
