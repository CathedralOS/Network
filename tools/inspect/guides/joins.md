# From a DNS response to a TCP handshake

Use `--joins` to ask which observed DNS answers could explain a connection
and how much time elapsed before its opening handshake. This is passive
evidence. Shared addresses, caching and an incomplete capture can all
change the set of plausible answers.

```sh
build/inspect/inspect tests/differential/joins.pcap --joins
build/inspect/inspect tests/differential/joins.pcap --joins --where 'flow.first=17 && tcp.stream=7 && ipv6.dst=2001:db8::8'
```

The first command emits eight `dns_connection` rows and a `join_summary`.
For the first connection, query 1 received reply 2 after 10,000 ticks.
Another 10,000 ticks passed before SYN 3. SYN-ACK 4 and ACK 5 completed
the handshake in 10,000 ticks. The fixture uses one microsecond per tick.
The second command selects the IPv6 opening at packet 17. Its evidence
still includes packets 15, 16, 18 and 19.

## Read a row

- `flow.first` is the original one-based first packet number. `stream`
  is the zero-based TCP stream number. A [packet expression](filters.md)
  in `--where` runs once per TCP flow on its first packet. All DNS and
  handshake observations remain available. Event expressions are rejected.
- `live` and `rejected` refer back to the original `query_packet` and
  `reply_packet`. Query IDs and delays are null when unavailable.
  `qtype` is 1 for A and 28 for AAAA. Use [DNS transactions](statistics.md)
  to examine the names separately. Rows omit names and addresses.
- `ttl_seconds` includes the shortest TTL along the observed alias path.
  An answer expires at that exact boundary. Capture order breaks ties
  between a reply and a SYN with identical timestamps.
- `dns_delay_ticks` and `reply_to_syn_ticks` use the reply's `resolution`.
  `tcp` contains the [opening packet numbers and delays](tcp.md) using
  `time.resolution`. Tick counts are decimal strings. For resolution
  values below 128 divide by 10 raised to that value to get seconds.
  Otherwise divide by 2 raised to the value minus 128.

| Status | Meaning |
| --- | --- |
| `candidate` | One earlier live answer matched the client's address and TCP destination. |
| `ambiguous` | Multiple live answers match, including repeated answers. Inspect each packet number. |
| `expired` | Matching evidence had reached its TTL. |
| `incomplete` | A question, timing or retained history was insufficient to resolve all candidates. |
| `missing` | No earlier retained answer matched on this link. |
| `midstream` | The first packet did not establish a client SYN. |

The [join rules](../../../analysis/joins/) require unicast UDP port 53
and an IN A or AAAA reply on the same client, IP family, capture section,
interface, device and VLAN stack as the connection. They follow aliases
within one Answer section and ignore Additional addresses. Connections
observed before a reply keep their original result.

## Export metadata to another tool

Use [`--joins --protobuf`](protobuf.md#dns-and-tcp-openings) to separate the
connection rows from the list of supporting and rejected observations.
Both use the first TCP packet number as the key. The binary report
omits names, addresses and payloads. It retains ports, sequence numbers
and timestamps, which can still identify traffic.

## Save the referenced packets

Use `--joins --capture` with an unchanged seekable file. The predicate
still runs on the opening packet. To keep a short trace for a reviewer,
identify the original connection first.

```sh
build/inspect/inspect tests/differential/joins.pcap --joins --capture --where 'tcp.stream=7' >build/opening.pcap
```

The output includes the query at 15, the reply at 16 and the three
handshake packets at 17 through 19. The inspector copies each packet
once in capture order. It includes every live and rejected reference.
For example, selecting packet 9 includes two DNS transactions because
one answer expired before the SYN. A midstream row retains its first
packet. A missing query or handshake step contributes no synthetic
packet. Consult the original JSON for these gaps. The new file gets
new packet and stream numbers when reopened.

This export **includes packet contents**. DNS names and even application
payload on the final ACK may be visible. Use the same precautions as
for [filtered captures](captures.md#filtered-capture-output). Resource
loss in the first pass, including references beyond either list of
eight, refuses the export with exit 4 and no partial evidence. An
unreadable input, change during replay or write failure can still
interrupt output. Check the exit status before using the result.

## Account for gaps

Read the summary and [exit code](../README.md#exit-codes) before using the
rows. `alias_only`, `unpaired` and `incomplete` describe observations
that lacked address, question or message evidence. Exit 4 flags resource
limits such as 4,096 tracked conversations, 256 retained answer sets,
evicted pending queries or omitted references beyond eight per list.
Counts remain visible. A row with `limited` had already lost DNS input
when its opening was observed.
