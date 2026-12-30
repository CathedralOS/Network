# Observe DNS fallback in a guest trace

The recordings in this directory came from the Network guest resource
lab. Cathedral made a DNS query for `omega.invalid` on a private guest
network. The local responder intentionally set the UDP TC flag. Each
file retains only packets with UDP or TCP port 53. We selected those
packet numbers with TShark and copied the original bytes with
`editcap -F pcap -r`, then ran `gzip -n`. Packet IDs below refer to
these trimmed files.

| Sample | Observed behavior |
| --- | --- |
| [resources](resources.pcap.gz) | UDP packets 1 and 2, TCP query 6 and response 8 with address 10.0.2.2 |
| [alternate](alternate.pcap.gz) | An alternative address 10.0.2.9. A syntactically complete reply is independent of application policy |
| [truncated](truncated.pcap.gz) | A second TC reply, this time split over TCP packets 8 and 9 |
| [oversize](oversize.pcap.gz) | A 1201-byte TCP length prefix, then FIN without a complete body |
| [silence](silence.pcap.gz) | A TCP query without a captured reply |
| [retry](retry.pcap.gz) | A four-byte TC prefix, another malformed packet and a repeated UDP query. Packet 5 has two possible origins |

Run `make -f tests/differential/Makefile dns-fallback` after
`make inspect`. [The comparison](Makefile) takes packet links and
segment numbers from TShark and computes each duration from the captured
epoch timestamps. The repeated query is intentionally ambiguous even
though TShark reports a single link. Additional copies change both TCP
transaction IDs without updating checksums, separate the transports
across sections, hide a competing response with a filter and exhaust
the 256-reply budget. They remain offline.

The [exchange export](../../../tools/inspect/guides/dns.md#save-the-udp-and-tcp-exchange-together)
comparison uses editcap for exact packet bytes and TShark for both TC
bits. A second PCAPNG section repeats the same traffic. Its interface
identity and timestamps survive selection. Additional refusal cases
include a truncated original question with enough bytes to correlate,
competing truncations, an unresolved second exchange and a pipe.

The same target checks [twelve untrimmed guest captures](../../../examples/resources/dns/)
on IPv4 and IPv6. Each family includes an ordinary UDP reply without
truncation, a complete TCP answer, an alternate address, a second TC,
an oversized prefix and a silent resolver. Run only this part with
`make -f tests/differential/dns-fallback/Makefile guests`. Use
`GUESTS=/path/to/recordings` to replay a fresh lab run.
