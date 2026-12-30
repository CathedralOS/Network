# From a DNS response to a TCP handshake

Use `--joins` to ask which observed DNS answers could explain a connection
and how much time elapsed before its opening handshake. This is passive
evidence. Shared addresses, caching and an incomplete capture can all
change the set of plausible answers. Follow a selected connection into
[HTTP/1.1 headers](http-joins.md) or [a TLS server reaction](#follow-the-first-tls-response).
For UDP, compare each [QUIC Initial](quic.md#compare-previous-dns-answers)
with the earlier answers on the same link.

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

## Follow the first TLS response

`--joins --tls PORT` follows the TCP opening into the first visible
ClientHello and server reaction on that service port. It keeps original
packet and stream numbers. DNS candidates still freeze at the SYN.
Use an explicit nonzero port and optionally filter the first TCP packet.

```sh
make -f tests/differential/Makefile tls-joins
build/inspect/inspect build/differential/joins-tls.pcap --joins --tls 443 --where 'tcp.stream=0'
gzip -dc tests/differential/tls-retry.pcap.gz | build/inspect/inspect /dev/stdin --joins --tls 18445
```

The generated example starts with DNS packets 1 and 2, then SYN 3,
SYN-ACK 4 and ACK 5. ClientHello spans packets 6–7. The server reply
spans packets 8–9. All DNS evidence remains available when filtering.
In the `tls` object, `client_first` and `server_first` identify the
starting packets. `client_packet` and `server_packet` identify completion
of the observed TLS records. The values below share `time.resolution`.

| Duration | Example | Interpretation |
| --- | --- | --- |
| `ack_to_client_ticks` | 3000 | Final TCP handshake ACK to complete ClientHello |
| `response_ticks` | 5000 | Complete ClientHello to complete server reaction |
| `query_to_response_ticks` | 14000 | Original DNS question to server reaction |

A reaction can be `server_hello`, `retry` (HelloRetryRequest), or
`fatal_alert` with a visible alert description. None proves successful
authentication. `clock` describes the response measurement. A missing,
disputed or reversed duration is null. The full duration additionally
requires one unambiguous live DNS answer, a matching SNI, comparable
timestamps and a complete TCP opening before the client hello. No
encrypted traffic is interpreted.

`sni` describes a case-insensitive comparison of the visible server
name against **the original question**, even for an alias. Only live
candidates participate. `agreeing_replies` lists matching reply packet
numbers. No hostnames leave this report. A shared IP can still have
`status: ambiguous` with a single `agrees` result. More than one match
reports `multiple`. Other results include `different`, `no_candidate`,
`absent` (no SNI), `unobserved` (no ClientHello), `unsupported` and
`incomplete`. SNI can refer to an outer name or a different intended
service. Agreement alone cannot prove which lookup an application used.

The `payload_packets` list gives original one-based packet numbers.
It includes byte-verified repeated segments (`duplicate_segments`) and
segments that repeat a verified prefix before adding new bytes
(`overlapping_prefixes`). A repeated ClientHello before the response
can contribute evidence even if the original was already complete.
A gap, reset, truncation, conflict or unverified overlap stops that
connection. `failed_packet` identifies the stop. An unanswered request
or partial record at end of input has no failing packet. For reordered
input use [single-stream replay](applications.md).

The TLS views reserve an additional 4 KiB per sender for comparing
repeated bytes, plus 128 packet numbers per flow. This adds about 37 MiB
of virtual memory across all 4,096 flow slots. Only selected streams
use these pages. Repeated bytes outside the window are `unverified`.
Up to 64 partial hellos can retain 4,096 bytes each. A TLS resource
limit, including a 129th supporting payload packet, increments
`tls_limited` and sets exit 4. Use plain `--joins` for opening-only
capture and Protobuf output.

### Retain the first TLS reply

Use `--joins --tls PORT --capture` to include the packets listed in
`payload_packets` alongside [DNS and TCP evidence](#save-the-referenced-packets).
Run the JSON command first to identify packet numbers in the original.

```sh
make -f tests/differential/Makefile tls-evidence
build/inspect/inspect build/differential/tls-evidence.pcap --joins --tls 443 --where 'tcp.stream=0'
build/inspect/inspect build/differential/tls-evidence.pcap --joins --tls 443 --capture --where 'tcp.stream=0' >build/hello.pcap
```

The example retains DNS packets 1–2, opening 3–5 and TLS packets 6,
8–11, 13 and 15. Packets 7 and 14 only acknowledge data. Packets 12
and 16 carry other data. The export excludes all four. **Whole
packets are copied**, so names, unrelated coalesced payload and
private data can still be present.

Missing DNS is allowed. Ambiguous answers and rejected candidates are
retained together. Every selected flow must have a complete conventional
TCP opening, a ClientHello and its observed reaction. A visible fatal
alert or retry qualifies. A missing reply, disputed order, unverified
bytes or conflicting data before the reaction refuses the entire
selection with exit 9 before output. Resource exhaustion refuses it
with exit 4. A connection freezes at its first reaction. Later
retransmissions or disagreements do not revise that evidence.

### Compare service phases

Use `--joins --tls PORT --latency` to compare six distributions across
the same selected connections. The capture is scanned once. For example,

```sh
build/inspect/inspect build/differential/joins-tls.pcap --joins --tls 443 --latency
```

The six `latency_summary` rows contain counts and p50, p95 and p99
bounds in seconds using the [standard histogram](statistics.md#read-the-histogram).
Each selected connection contributes one sample or one missing value
to each phase. The final `join_summary` retains the DNS and resource
counters. Check the exit code even when summaries were printed.

| Metric | Starts at | Ends at |
| --- | --- | --- |
| `dns.time` | DNS question | DNS answer |
| `join.reply_to_syn` | DNS answer | TCP SYN |
| `tcp.analysis.initial_rtt` | TCP SYN | Final ACK |
| `join.ack_to_client` | Final ACK | Complete ClientHello |
| `tls.time` | Complete ClientHello | First TLS reaction |
| `join.query_to_response` | DNS question | First TLS reaction |

The `join.*` labels identify summary metrics only. DNS phases require
the same unique candidate and SNI agreement as the full interval. One
lookup used by multiple connections can therefore contribute repeatedly.
Other phases can still be timed when DNS is ambiguous. Alert and retry
times count as responses. Inspect the [individual rows](#follow-the-first-tls-response)
to distinguish them from ServerHello. The full distribution measures
complete chains directly. Adding percentile bounds from different
phases would mix connections.

The example selects 11 connections. All 11 have a measured TCP opening,
seven have a measured TLS reaction and only two have a timed chain from
DNS through a reaction. No hostname is printed.

### Group phases by an opening packet field

Add `--by FIELD` after `--latency` for TLS and HTTP/1.1. The grouping
key comes from the opening TCP packet, just like `--where`. Every phase
uses the same key even when it measures a different packet. For example,
group by the server's full IPv6 address.

```sh
build/inspect/inspect examples/resources/resources-6.pcap --joins --http 18184 --latency --by ipv6.dst
```

The capture contains two first responses from `2001:db8:1::2`. The
`http.time` group gives packet 29 as the fastest response and 69 as
the slowest. Use `tcp.src_port` to separate the two openings.
Choosing a field can disclose addresses and other identifying metadata.

For each metric the output contains up to 256 [group rows](statistics.md#group-responses-by-a-numeric-field),
a group summary and a global distribution summary. Group rows and
their summaries identify the phase in `metric` and the key in `field`.
Absent and repeated keys remain outside the groups. If keys overflow,
global phase counts remain complete and exit 4 warns of omitted keys.
Packet metadata and scalar wire fields are available. Application
fields and sensitive strings are rejected as grouping keys.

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
