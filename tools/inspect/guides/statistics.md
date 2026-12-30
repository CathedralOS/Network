# Count traffic, endpoints and field values

[Inspector guide](../README.md) · [Exit codes](../README.md#exit-codes) · [Code paths](../views/README.md)

Choose the unit you want to count before applying a filter. Check each final summary for missing evidence and omitted rows. For per-conversation rows, see [TCP and UDP conversations](tcp.md#conversations-and-tcp-evidence). Run commands from the Network root.

- [Capture statistics](#capture-statistics)
- [Service statistics](timeline.md#count-packets-and-events-by-service)
- [Traffic intervals](#traffic-intervals)
- [Event intervals](#event-intervals)
- [TCP and UDP endpoints](#tcp-and-udp-endpoints)
- [DNS questions and response times](#dns-questions-and-response-times)
- [Response latency](#response-latency)
- [Field value counts](#field-value-counts)

## Capture statistics

```sh
build/inspect/inspect tests/differential/mixed.pcap --stats
build/inspect/inspect tests/replay/dns.pcap --stats --where dns.answer.ttl
```

`--stats` emits JSON Lines after a successful read through EOF. The first
example scans 15 packets, reports 1418 original bytes, two fragmented
packets and three packets with checksum mismatches. The second scans two
packets and selects one 88-byte DNS response.

- `capture_stats` separates scanned packet and byte totals from selected
  totals, dissection statuses, checksum mismatches and coverage limits.
  Capture truncation and a short dissection can overlap. Checksum mismatch
  counts can also overlap any status.
- Ten `size_stats` rows use inclusive original length ranges. The last
  starts at 5120 and has no upper bound. Empty ranges omit extrema.
- `interface_stats` rows include selected timing extrema in raw ticks, clock
  metadata and backward steps. Untimed groups omit timing extrema.
- `protocol_stats` rows use one-based IDs and parent references. Frame
  totals count each packet once per path. `span_bytes` covers all observed
  instances of the layer including its descendants. Divide original bytes
  by nonzero packet count for mean frame size.

Byte totals and clock values are decimal strings for exact export. See
[statistics](../../../analysis/statistics/) for the bounded interface and
protocol tables, timestamp rules and interpretation of missing evidence.

## Traffic intervals

Use `--interval SECONDS` for packet counts and byte totals. Add
`--sum FIELD,...` to [measure up to four fields](intervals.md#numeric-measures)
over the same interval. See [clock alignment](intervals.md#traffic-intervals)
for late, untimed and omitted packets.

## Event intervals

Use `--decode NAME PORT --interval SECONDS` or `--tcp --interval SECONDS`
to count [events and completing packets](intervals.md#event-intervals).
See [new and repeated TCP payload](intervals.md#compare-new-and-repeated-tcp-bytes)
for a multiple-field comparison on one stream.

## TCP and UDP endpoints

```sh
build/inspect/inspect tests/replay/dns.pcap --endpoints
build/inspect/inspect tests/replay/dns.pcap --endpoints --where dns.answer.ttl
```

`--endpoints` groups each transport address and port within a capture
scope. The JSON rows include first and last participating packet numbers,
a conversation count, and separate sent and received frame and payload
totals. Byte totals are decimal strings. The first example shows port 53
receiving 72 frame bytes and sending 88. The filter in the second example
selects only packet 2, so port 53 has no received bytes in that view.
Filtering occurs before grouping. Filtering out a connection's opening
or closing packets may affect inferred TCP tuple reuse.

The final `endpoint_summary` reports skipped and over-budget packets
among selected records. By default up to 8192 endpoints can participate
in 4096 retained [conversations](../../../analysis/conversations/).
A nonzero `limited_packets` count means the report is partial, including
traffic from known endpoints to omitted peers. Check the summary even
on a successful exit.

Use `--capacity N` to retain between 1 and 1048576 **selected**
conversations. Space for endpoints is allocated after the scan based
on the actual retained count. When the filter also uses original
flow fields, size that [separate index](filters.md#size-the-flow-index)
with `--flows N`. For example, select one original stream and count only
its participating endpoints.

```sh
build/inspect/inspect tools/inspect/fixtures/application.pcap --endpoints --capacity 1 --flows 8192 --where 'tcp.stream=1'
```

A full original flow index returns status 4 after output. An allocation
failure returns 4 before writing any endpoint rows. The
[endpoint comparison](../../../tests/benchmarks/capture/conversations.mk)
checks address, port and both directions against TShark.

## DNS questions and response times

```sh
build/inspect/inspect tests/replay/dns.pcap --dns
build/inspect/inspect tests/replay/dns.pcap --dns --where dns.answer.ttl
```

**Plain `--dns` exports DNS question names.** Use it on captures authorized
for inspecting DNS metadata. It emits a JSON row for each packet selected
by the UDP port 53 heuristic. Case and label boundaries survive export.
Within a label only ASCII letters, digits, hyphen and underscore appear
literally. Other octets use a DNS backslash and three decimal digits after
JSON decoding. A dot inside a label becomes `\046`. Root is `.`.

A display filter selects rows after correlation. The second example
emits only response packet 2, paired with query 1, with a delay of six
ticks at decimal resolution 6, or six microseconds. `delta_ticks` is a
decimal string and is null without a timed, ordered, unique pair.
`backward` reports a timestamp below the highest prior DNS timestamp of
that interface. The capture timestamp offset cancels out.

`first` is the first DNS packet of the scoped UDP tuple. `status` describes
packet dissection. `outcome` describes question matching, including
ambiguity, incomplete evidence and unsupported cases. `request` is zero
without a unique match. Candidate, expiry and eviction IDs are original
packet numbers. `rcode` is the four-bit DNS header code. See the
[question correlator](../../../analysis/dns/) for matching and history loss.
Each interface retains up to 16 outstanding questions for 30 seconds.
The capture retains up to 4096 observed DNS tuples. Further tuples emit
`limit` with a zero first packet. This mode does not include IP fragment
reassembly, TCP DNS or encrypted DNS transports.

## Response latency

Use `--latency` to measure elapsed time between request and response. HTTP/1.1 measures the entire transfer, including any
response body. Use `--decode dns PORT` for length-prefixed messages over
TCP and `--dns` for UDP port 53. Filter before aggregation to isolate
a service, flow or response class.

For [QUIC](quic.md), use `--decode quic PORT --latency`. Each linked
first server Initial, Retry or Version Negotiation contributes one
sample from the original client Initial. Group by `quic.long.version`
for the observed response version, including zero for Version Negotiation.
Export `quic.handshake_time` separately for server Handshake timing.

For [TLS](events.md#time-the-first-tls-response) use `--decode tls PORT`
or `--decode proxy PORT`. Both measure the first server reaction to a
visible ClientHello, including a HelloRetryRequest or immediate fatal
alert. With a proxy, group by `proxy.target_port` to compare tunnels.
The CONNECT response itself contributes no TLS sample.

For [both HTTP versions](web.md#compare-completed-transfers), use
`--decode web PORT[,PORT] --latency`. This measures request header to
final response completion, including any request body after the opening
header and the response body. Add `--by web.response.status` to group
completed transfers by final status.

For [cleartext HTTP/2](events.md#follow-concurrent-http2-responses),
`http2.time` measures from the opening request HEADERS packet to the
opening final response HEADERS packet. A split block contributes when
END_HEADERS completes it. Select a stream or group by status to compare
concurrent responses, including several in a single capture packet.
Unmatched and untimed final statuses add to `missing`. Informational
statuses, DATA, trailers and resets make no latency sample. To examine
body completion times, filter on `http2.complete=true` and export
`http2.elapsed` with `--tsv`.

For [MQTT 3.1.1](events.md#match-mqtt-replies) or [MQTT 5](events.md#query-mqtt-5),
each selected CONNACK,
PUBACK, PUBCOMP, SUBACK, UNSUBACK or PINGRESP contributes once. The
elapsed time for QoS 2 runs from PUBLISH to PUBCOMP, or to a negative
PUBREC in MQTT 5. Inspect individual
`mqtt.step_time` fields for the intermediate stages. Unmatched, ambiguous
or untimed final controls add to `missing`.
For connection setup, see [TCP initial round-trip time](tcp.md#initial-round-trip-time).

```sh
build/inspect/inspect tools/inspect/fixtures/objects.pcap --decode http 38080 --latency --where 'http.response.code=200'
build/inspect/inspect tests/differential/tcp-dns.pcap --decode dns 53 --latency
build/inspect/inspect tests/differential/tcp-dns.pcap --follow 1 --large --decode dns --latency --where 'dns.time>=1.5'
build/inspect/inspect tests/differential/joins.pcap --dns --latency
build/inspect/inspect tests/replay/dns.pcap --dns --latency --flows 512 --where 'dns.flags.response=true && flow.reverse=true'
```

For one population across service phases use
[DNS, TCP and TLS](joins.md#compare-service-phases),
[HTTP/1.1 request headers](http-joins.md#compare-phases) or
[DNS and QUIC](quic.md#compare-quic-service-phases).

### Group responses by a numeric field

Add `--by FIELD` after `--latency` for HTTP or TLS responses, DNS replies over
UDP or TCP, MQTT terminal controls or TCP ACK round trips. Select a single numeric field as
for `--values`. Use an indexed field to disambiguate repeated values.
The selection runs after pairing. Unselected requests can still supply
a duration. The ordinary histogram and protocol totals follow the groups.

```sh
build/inspect/inspect tests/differential/joins.pcap --dns --latency --by dns.qtype
build/inspect/inspect tools/inspect/fixtures/objects.pcap --decode http 38080 --latency --by http.response.code
build/inspect/inspect tools/inspect/fixtures/http2.pcap --decode http2 38082 --latency --by http2.streamid --where 'http2.headers.status=200'
build/inspect/inspect tests/differential/tcp-dns.pcap --tcp --latency --by tcp.src_port
build/inspect/inspect tests/differential/mqtt.pcap --decode mqtt 19883 --latency --by mqtt.msgtype
```

An explicit IPv6 key such as `ipv6.src` or `ipv6.dst` groups both
64-bit halves together. Its `value` is a full eight-word hexadecimal
address. Numeric fields such as `ipv4.src` retain their decimal format.
Choosing an address field reveals the address. As with other repeated
fields, `ipv6.addr` on a packet containing both addresses counts as
repeated. [Service phase groups](joins.md#group-phases-by-an-opening-packet-field)
use the opening packet instead of each response.

The first command separates two measured A replies (mean 7.5 ms)
and one untimed A reply from one measured AAAA reply (2 ms).
A `latency_group` reports its key,
sample count and missing durations. Measured groups include the mean,
extrema in seconds and packet numbers for both extrema.

The `latency_groups` summary counts responses with absent or repeated
keys. Neither enters a group. The [table](../../../analysis/statistics/#response-groups)
keeps the first 256 keys. Additional keys increment `omitted` for each
response and produce exit 4. Those samples remain in the full histogram.
Saturation also produces exit 4.

### Read the histogram

In the original HTTP example, the capture has two successful responses. Its p50 is 45.339 ms
at packet 6. Its p95 and p99 are 46.356 ms at packet 11. The TCP DNS
example has replies after one and two seconds. The replay command
keeps only packet 6, the slower reply.

The UDP example in `joins.pcap` has three timed replies and one unmatched
answer. The p50 is 5 ms in packet 7. UDP latency output omits question
names. Its final `dns_udp_summary` counts all observed messages by
outcome and the number selected. An untracked tuple produces a resource
limit exit. The last command selects one response while the hidden
question still supplies its request time. `--flows` sizes the original
packet index. The [DNS correlation limits](#dns-questions-and-response-times)
apply independently.

- A `latency_bucket` row reports the observed `low` and `high` durations
  as decimal seconds, their packet numbers, the count in that bucket
  and the cumulative count. Rows are ordered from fastest to slowest.
- The `latency_summary` gives `samples`, `missing` and `excluded`.
  Missing responses lack a valid time measurement, for example after
  a clock regression or ambiguous DNS pairing. Excluded rows are other
  matching events such as requests or HTTP interim responses. The
  ordinary protocol summary follows, including gaps and limits.
- For each percentile, read `rank`, `low` and `high`. Equal bounds give
  the exact answer. Otherwise the nearest-rank value lies in the
  reported interval. Follow the two packet references to inspect the
  evidence. The summary omits percentiles for no samples or saturation.

The [histogram](../../../analysis/statistics/README.md#response-latency)
uses fixed memory. It groups two significant digits per bucket,
retains exact clock precision at both ends and separates zero from
positive sub-femtosecond delays. For individual samples, use
`--tsv http.time` or `--tsv dns.time` with TCP stream decoding.
For UDP use the `delta_ticks` and `resolution` fields from `--dns`.

## Field value counts

```sh
build/inspect/inspect tests/differential/dns-answers.pcap --values dns.answer.ttl
build/inspect/inspect tests/differential/tcp-dns.pcap --decode dns 53 --values dns.qclass
build/inspect/inspect tests/differential/mqtt.pcap --decode mqtt 19883 --values mqtt.qos --where 'mqtt.topic="local/data"'
build/inspect/inspect example.pcap --values tcp.src_port --capacity 65536
```

Use `--values FIELD` to count one scalar column after selection. Inspect
`--filters` for `values:true`. Indices and span attributes work as in
TSV. Sensitive strings and exact epoch seconds are excluded. You can
still filter on them. Address fields can disclose sensitive metadata.

Each `field_value` has a decimal string value, occurrence count, row
count, distinct packet count and first and last packet numbers. Status
and HTTP method columns also include their symbolic value. Rows count
selected packets, or selected completed events under `--decode`. In the
second example four questions occur across three completion packets.
An event projection of a frame field counts that frame again for each
selected event. A repeated wire value counts once per occurrence.

Output is sorted by descending occurrences with ties in encounter order.
`field_summary` reports selected rows, distinct packets, rows with and
without evidence, total occurrences, retained value count and omitted
occurrences. A stream's normal protocol summary follows. Empty selections
still produce summaries. By default the first 256 distinct values keep their counts.
New values above capacity increment `omitted_occurrences` and lead to exit
4. A saturated occurrence counter also returns 4. See the
[statistics package](../../../analysis/statistics/README.md#value-distributions).

To choose a different limit, place `--capacity N` immediately after
`--values FIELD` and before any `--where`. Both packet and `--decode`
views accept 1 to 1,048,576 values. Only this option requests additional
OS pages. It budgets 80 bytes per distinct value on Linux x86-64, rounded
to whole pages, up to 80 MiB. Allocation failure returns exit 4 before
reading the capture. The inspector releases the pages after success or
failure. Conversation and stream limits are independent. See the
[million-value test](../../../tests/benchmarks/capture/README.md#field-value-capacity).
