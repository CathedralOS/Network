# Offline TShark comparisons

Run `make inspect && make -f tests/differential/Makefile` at the repository
root with jq, TShark and editcap. Verified with jq 1.7 and Wireshark 4.4.19.
Only local synthetic captures are read. TShark runs with name resolution
disabled and IPv4, TCP and UDP checksum verification enabled. Both raw outputs
and the normalized rows are saved in `build/differential`.

[NTP timing and exchange export](ntp.mk) compares five captures
against TShark, including IPv4 and IPv6 [chronyd replies](../../examples/streams/sntp/).
Run `make -f tests/differential/ntp.mk` to isolate row, clock,
duplicate, ambiguity and export checks.

For each row, compare packet number, timestamp, captured and original lengths
and the complete set of [mapped numeric fields](fields.tsv). Preserve wire
order for repeated fields. Missing and unexpected fields fail the comparison.
The fixture coverage check requires every mapped name to occur. These 65
rows exercised 197 names locally.

| Source | Transformations | Rows |
| --- | --- | ---: |
| [DNS](../replay/dns.pcap) | PCAP, PCAPNG, PCAPNG cut after UDP headers | 6 |
| [Mixed](mixed.pcap) | PCAP, PCAPNG, one TCP packet cut after its header | 31 |
| [TCP](../../tools/inspect/fixtures/tcp.pcap) | IPv4 link type PCAP | 5 |
| [Capture link types](links.pcapng) | PCAPNG with NULL, LOOP, SLL, SLL2 interfaces | 6 |
| [TCP options](tcp-options.pcap) | SYN options and an ACK with two SACK blocks | 2 |
| [IPv6 extensions](ipv6-options.pcap) | Routing, atomic Fragment and Authentication headers | 3 |
| [DNS responses](dns-answers.pcap) | CNAME, A and AAAA answers plus a name error | 2 |
| [NTPv4](ntp.pcap) | Client request and server response with matching origin timestamp | 2 |
| [STUN Binding](stun.pcap) | Request with fingerprint, IPv4 and IPv6 mappings, error | 4 |
| [IPv6 discovery](ndp.pcap) | Router and neighbor solicitations and advertisements | 4 |

The mixed Ethernet PCAP uses independently constructed synthetic frames.
No Omega writer or dissector produced its bytes. Checksums were calculated
with one's-complement addition over the headers and applicable pseudoheaders.
It includes these records in order.

| Packet | Evidence |
| --- | --- |
| 1 | Ethernet/IPv4 ARP reply |
| 2–3 | TCP with options and two payload bytes, over single-tag IPv4 and double-tag IPv6 |
| 4–5 | Odd-length ICMPv4 and ICMPv6 echo requests |
| 6 | ICMPv6 Packet Too Big, MTU 1280, with quoted IPv6 header |
| 7–8 | Non-initial IPv4 and IPv6 fragments with 16-byte offset |
| 9 | IPv6 Hop-by-Hop and Destination Options followed by UDP |
| 10–11 | DHCPv4 acknowledgement with lease timers, router and DNS, then request with requested address |
| 12 | IPv4 UDP checksum absent |
| 13–15 | Deliberately incorrect IPv4 and UDP, TCP, then ICMP checksums |

The [reference adapter](reference.jq) converts TShark hex, address, fragment
and checksum representations. VLAN TCI uses the raw two bytes underlying
the VLAN ID. IPv6 addresses use two decimal limbs per half to preserve values
above 2⁵³. The adapter selects the inner EtherType and the outer IPv6 header
of the ICMPv6 error. It treats that error’s MTU as its complete four-byte
detail field. Extension order, address lists, DNS answer multiplicity and
microsecond timestamp range are specific to these captures.

The [follow check](follow.jq) compares both senders’ frame and payload totals
and each exported byte against frame numbers, raw sequence numbers and
payloads from TShark. Missing evidence stays a gap. The conflicting byte is
checked against both contributing frames. This uses packet observations so
the reference need not choose which overlapping byte to deliver.

These comparisons do not test general dissector coverage, individual field offsets,
endpoint delivery, arbitrary reassembly or arbitrary timestamp precision.

Two additional display-filter checks compare selected packet numbers and
tab-separated numeric columns. One combines IPv6 prefix matching, VLAN or
UDP observations and fragment exclusion. The other combines IPv4 prefix
matching, a frame byte search for the ASCII label `example` and DNS TTL.
Frame metadata checks compare selections by interface, number, original
and captured length over mixed links and truncation on shortened DNS frames.

Run `make -f tests/differential/Makefile contains` to compare the
[byte searches](query.mk) against TShark for frame, IPv4, IPv6, TCP,
UDP, payload and DNS scopes. The [DNS stream](tcp-dns.pcap) splits a
response across packets 5 and 6. A search for its first eight bytes
selects packet 6 in the reconstructed message and no individual payload.

The [field-comparisons target](query.mk) checks field-to-field comparisons
against TShark on captured and original lengths, addresses, ports, counts,
repeated DNS TTLs and TLS record lengths. Wireshark 4.4 uses an implicit
`all` for inequality. The inspector defaults to `any` for all operators.
Use explicit quantifiers when comparing repeated values across tools.

The [value-capacity target](query.mk) compares the compact and expanded
indexes on packet fields and all six stream protocols. It checks partial
results, invalid capacities and a forced allocation failure.

The [tree check](tree.jq) compares offsets and lengths from TShark's
`jsonraw` representation on the same 65 synthetic rows. For the comparison,
IPv6 extension header lengths are added to the base header size. Ethernet,
VLAN, IP, TCP and UDP use header spans. ARP, DHCP, DNS and ICMP use complete
observed spans. The check also validates containment, parent links and exact
field ownership and compares all original packet fields to the flat output.
The generated `.raw` files include the synthetic frame bytes.

The [application check](application.jq) compares eight HTTP, WebSocket and
TLS units across two explicitly selected TCP conversations. The synthetic
fixture splits the HTTP request and first TLS record across segments. The
check compares completion packet, HTTP method and response status, frame
opcodes, content types and payload lengths.

The multidevice fixture carries DNS and ICMPv6 over four capture link
types. It repeats a DNS question on two device indices of the same SLL2
capture interface. For the tree comparison both Linux versions map to
TShark's SLL layer, and both BSD versions to its NULL layer.

The [statistics check](statistics.jq) compares frame and byte totals,
length extrema, truncation, size bins and checksum mismatches against the
independent TShark field observations. It checks protocol paths and frame
counts and bytes against `-z io,phs` on the same fourteen inputs. The common
hierarchy omits IPv6 extensions, DNS subfields, zero-byte speculative
layers and TShark's data and diagnostic leaves. It combines the two SLL
versions and the two BSD loopback link types.

The seven-record [binary export fixture](../../tools/inspect/fixtures/export.pcap)
contains a synthetic TCP handshake, two payloads and an orderly shutdown.
It uses raw IPv4 with valid IP and TCP checksums. Both binary output
directions are compared with TShark's `-z follow,tcp,raw,0` in hex.
The same check covers `--large` on an editcap PCAPNG conversion.
The [long-stream benchmark](../benchmarks/capture/#large-tcp-export)
repeats the byte comparison with over 127 MiB in one direction.
The first includes a NUL, a non-UTF-8 byte and a newline.

The [endpoint check](endpoints.jq) compares sender and receiver frame
counts and original byte totals by IP and port with TShark's
`-z endpoints,tcp` and `-z endpoints,udp` on the export and DNS fixtures.

The [DNS timeline check](dns.jq) compares the original question name and
type, unique request ID and exact six-microsecond delay against TShark's
`dns.qry.name`, `dns.qry.type`, `dns.response_to` and `dns.time` in classic
PCAP and converted PCAPNG.

TShark also reopens `--capture` output for both DNS formats and for a
selected SLL2 device in a mixed-link PCAPNG file. The checks compare
timestamps, lengths, interface and device identity or DNS answer fields
to independently filtered original records. For an additional libpcap
check after the suite, run `tcpdump -nn -tt -r` on
`build/differential/dns.pcap.selected` and
`build/differential/dns.pcapng.selected`.

For [event subsets](event-capture.mk), use TShark to select original
packet numbers and editcap to copy only those records. Compare the files
byte for byte for DNS over TCP, HTTP responses, MQTT publishes and a TCP
repeat. Two selected DNS queries share one frame. Check its original
comment and clock after combining four PCAPNG sections. Test name
retention separately from packet selection, including malformed and
oversized name tables, and check write errors with `/dev/full`.
The [long SSE recording](../benchmarks/capture/Makefile) checks selection
of event 32,768 after several window refills.

For [whole flows](flow-capture.mk), derive matching stream numbers in
TShark, enumerate all original packet numbers for those streams and
compare to editcap subsets. Shift a reused connection's clock and
duplicate a PCAPNG interface to check that matching by tuple alone would
fail. Select three connections across 130 sections. A full table and a
pipe input must both fail before a header is emitted.

The [service timeline tests](timeline-flows.mk) select UDP and TCP
conversations together, including guest traffic with out-of-order
payloads. Compare both address families byte for byte against editcap.
Conflicts and queue pressure must fail before any output. Mutate the
last byte of a private capture during replay and verify the emitted
prefix against the unchanged original.

The [active decoder comparisons](active-decoders.mk) interleave
4,097 HTTP requests before any replies. Check every packet number,
stream, method, status code and response link against TShark. Join
TShark's Host and URI to every reply by its original request packet
and check the inspector's explicit linked text columns. Repeat
with 65,536 connections using the [scale recipe](../../tools/inspect/guides/busy.md).
A separate capture places the same peer recordings in different
PCAPNG sections on both sides of the 4,096-decoder boundary.

The [DNS exchange tests](dns-exchanges.mk) compare split, coalesced
questions and reverse-order replies against editcap subsets. An
[Unbound recording](dns-peer.pcap.gz) uses ID 0xb101 for every query.
The first connection splits a prefix and then completes two differently
named questions together. The second duplicates one question. TShark
checks the names, split and answer bytes. The inspector must preserve
the unique pairs and refuse duplicate candidates. TShark's
`dns.response_to` can be ambiguous for reused IDs, so compare the actual
payload packets using their direction, names and addresses.

To regenerate in an isolated Linux namespace with Unbound, socat, ip,
libpcap and the usual inspector test tools, run
`make -f tests/differential/dns-peer.mk live` after `make inspect`.
[Peer settings](dns-peer.conf) bind only to the namespace loopback.
The checked-in capture was collected with Unbound 1.26.2 and no host
interfaces. The default suite runs [offline](dns-peer.mk).

The [UDP exchange test](udp-exchanges.mk) uses TShark to locate a
response and its original query, then checks the editcap subset.
Select a late reply among 8,193 pairs across a window boundary.
Check the exact expiry deadline, a section reset, history overflow,
a limited flow table and multicast exclusion. The optional live DNS
lab also reuses one UDP tuple and ID after the first reply, and checks
each peer address and response link before selecting the second pair.

The [HTTP/1 exchange test](exchange-capture.mk) asks TShark for the
request packet and reassembled response segments of `/part`. The same
three packets must be selected by path, chunked framing, request
link or ordinal. TShark then exports the original object from the
subset. Also check a split upgrade request, repeated tuples, PCAPNG
comments and a missing middle or final segment.

The [paired HTTP fields test](http-requests.mk) joins TShark's request
frames to response events and checks latency, exported packets and
both execution modes. [Generated records](http-requests.awk) cover
same-packet pipelining, informational responses, duplicate Host and
pending request exhaustion and reuse. Their checksums are unset.

The [HTTP/2 counterpart](http2-requests.mk) joins [TShark pseudo-headers](http2-requests.jq)
to response frames from the two multiplexed peer fixtures. It checks
indexed authority reuse, a CONTINUATION, DATA, trailers and a reset.
[Offline records](http2-requests.awk) interleave three dynamic tables
with repeated stream IDs, 129 concurrent requests and a split HEADERS
followed by CONTINUATION. Both generators share a [pcap writer](stream-records.awk).
The [transfer comparison](http2-transfers.mk) uses [TShark header fields](http2-transfers.jq)
to check method and final status for interleaved GET, POST and PUT
requests with 103, 404, DATA and resets before and after final headers.
The checks also verify that predicates cannot expose query strings.

The [HTTP/2 exchange comparison](http2-capture.mk) reconstructs the
packet list for the second interleaved transfer from TShark frame
and reassembly observations. It compares all 83 records byte for byte
with editcap. Separate fixtures cover split request and reply blocks,
bidirectional DATA, resets, shared packets, PCAPNG comments, missing
payload and bounded history.

The two-record TCP options fixture uses IPv4, negotiated-option examples
and raw SACK sequence coordinates. It is independently byte-authored
with checksums checked against TShark. The reference disables relative
sequence display to compare both edges of each block. The adapter converts
TShark flag booleans to zero or one and the two-octet SACK-permitted
option to presence. A filter check combines two named flags and a
hexadecimal bitmask before comparing MSS, scale shift and timestamp fields.

The IPv6 extensions fixture is hand-authored. It includes nonzero DSCP,
ECN and flow label values, an experimental routing type with no segments
left, an atomic fragment and an AH envelope with synthetic data. The check
reads the header fields only.

The [large datagram comparison](large-datagrams.mk) reconstructs an
EDNS-padded DNS query in 64 fragments and a 6,144-byte HTTP upload in
seven, both arriving in descending offset order. TShark independently
checks transport checksums, lengths and source packet IDs for each
address family. The inspector also refuses whole-flow export on a
65th disjoint fragment. Run `make -f tests/differential/Makefile large-datagrams`.

The [fragment comparison](fragments.jq) first disables reference
reassembly to compare IDs, byte offsets, more-fragments bits and IPv6
Destination Options lengths across all 13 original observations. It then
uses editcap to isolate each accepted pair by original packet numbers
(1 and 4, 5 and 6, 7 and 8). This excludes the duplicate, overlapping
fragments and the deliberate cross-interface and cross-VLAN ambiguity.
Two-pass TShark reassembly checks source order, length, UDP ports and
checksum validity, DNS ID and question type against the inspector's
filtered reconstructed rows. The [full unfiltered output](../../tools/inspect/fixtures/fragments.jsonl)
checks the other fragment events separately.

## Repeated TCP payload in application scans

Run `make -f tests/differential/Makefile repeated-payload` after
`make inspect`. [These checks](retransmissions.mk) use the recorded
HTTP object flow to compare a 256-byte repeat, a repeated prefix with
a new suffix, a single altered byte and an 8,421-byte repeat across
the per-sender and shared verification windows. Modified copies are offline only.
TShark marks frame 11 as a retransmission even when the bytes differ.
The inspector stops on a conflict or insufficient history and rejects
a pending exchange export. Verified data yields the original message
lengths and an editcap-identical subset. Additional cases repeat a
single byte of a split DNS prefix and a complete TLS record.

[Shared history pressure](large-repeats.awk) repeats 5,041 bytes from
two segments and appends the rest of the HTTP response. Thirty other
senders leave the oldest required segment in the final shared slot.
The next sender evicts it. Even then a mismatch in the retained tail
must report a conflict. A matching tail with no opening bytes must
report an unknown overlap and withhold the transfer.

To compare both isolated guest PUT captures, run
`make -f tests/differential/retransmissions.mk guest` with
`UPLOAD` set to the directory containing `retry-4.pcap.gz` and
`retry-6.pcap.gz`. This compares all requests, statuses, lengths and
repeated payload totals to TShark. The PUT-only exchange retains the
original repeated body segment. Editcap independently selects the
client upload and the 201 response in that connection.

## HTTP/1.1 object export

The [16-packet capture](../../tools/inspect/fixtures/objects.pcap) comes
from curl 8.14.1 and nginx 1.26.3 on 127.0.0.1 port 38080 in a disposable
network namespace with loopback only. The two HTTP/1.1 GETs use one
connection. Serve `/intro` as six bytes (`first` and LF) and `/part` as
8192 uppercase A bytes with nginx `default_type text/html` and
`add_after_body /tail`. Serve `/tail` as `final` and LF. Request
`Connection: close` on the second GET. The second response crosses the
ordinary 4096-byte preview limit and the final chunk arrives separately.

Compare the catalog, both extracted objects, TShark's
`--export-objects http` files and the original bytes. Remove packet 11
with editcap, retaining both FINs. The gap must withhold even the first
object. Requesting object number 3 or zero must also emit nothing.

## Server-sent events

[sse-peer.mk](sse-peer.mk) checks a [loopback capture](sse-peer.pcap.gz)
of three nginx requests from curl against the [EventSource example](../../examples/events/).
TShark reports the HTTP status, packet references, media type and length.
The test compares both exported HTTP entities byte for byte with the
example files. It checks dispatch against the known event sequence,
including the record whose ID must never be committed at EOF.
The first event in packet 6 precedes HTTP completion in packet 12.
An editcap prefix ending at that first event exercises an open stream.
Check data predicates and explicit text columns against the known
multiline event and ensure no unterminated value escapes.

[Mixed service replay](timeline-sse.mk) checks those events alongside
MQTT topics and HTTP request paths. Both `live` targets also check
timeline selection and escaped output against their freshly recorded
NGINX traffic. Run `make -f tests/differential/Makefile timeline-sse`
for the offline comparisons.

The [second recording](sse-data.pcap.gz) carries a malformed UTF-8 byte,
an inherited ID, a multiline 8192-byte event and an empty event. Compare
TShark's HTTP object with the generated file and the completing TCP
payload with the matching TSV column. Preserve the complete 32768-byte
escaped data cell in ordinary and replay modes. Run
`make -f tests/differential/sse-data.mk offline` or recreate the fixture
with the [same nginx setup](sse-data.mk) using `live`.

```sh
make inspect
make -f tests/differential/sse-peer.mk offline
```

The optional live run requires Linux user and network namespaces,
iproute2, libpcap, nginx and curl. It brings up only the new namespace's
loopback device, listens on port 18181 and limits capture to seven
seconds and 128 packets. Pass `NGINX_BIN` to select a local nginx.
The live check uses relative packet ordering to allow for segmentation
differences.

```sh
make -f tests/differential/sse-peer.mk live
```

## HTTP/2

The 14-packet http2.pcap is a synthetic loopback transaction from nghttp
and nghttpd 1.64.0. In a disposable network namespace with only lo up,
serve two files named a and b containing `first` and `second!` (no line
endings) via `nghttpd --no-tls -a 127.0.0.1 -d public 38082`. Capture
only that namespace's test port with tcpdump 4.99.5 and request both URLs
in one call to `nghttp -nv http://127.0.0.1:38082/a http://127.0.0.1:38082/b`.
Packet grouping, timestamps and ephemeral ports may differ on another run.

TShark decodes TCP port 38082 as HTTP/2. Compare all 16 frames in order
per direction, including lengths, flags, stream IDs and packet numbers.
The capture groups several frames into single packets. Separate native
and Psi tests cover out-of-order fragments of one frame.

The hand-authored DNS responses use IPv4 with absent UDP checksums.
A mixed-case ANY question has three answers. The second and third owners
point to the compressed CNAME target in the first record. The checks
compare repeated type, TTL and RDATA length columns after filtering by
name and AAAA prefix. A separate NXDOMAIN reply tests suffix selection
and the four-bit reply code.

The HTTP/2 check also compares methods, status codes and the total count
of 26 decompressed fields with TShark. Both streams use the same
directional HPACK tables. The second request uses six indexed fields.

The [TCP DNS fixture](tcp-dns.pcap) splits a length prefix between
segments, then finishes two questions in the same packet. Replies arrive
in reverse order, with the second crossing a segment boundary. The
[comparison](tcp-dns.jq) checks all nine IPv4 and TCP checksums, message
lengths and completion packets, header values, question types and classes,
and request associations against two-pass TShark. Logical message serials
also distinguish requests that share a packet number.

The [interval check](interval.jq) compares the same TCP DNS capture
against TShark's `-z io,stat,3` for all frames and for TCP data frames.
It checks original byte totals, packet counts and boundaries aligned
to the first observed packet even when the filter excludes that packet.

[Event intervals](event-intervals.mk) compare TShark's frame timestamps,
packet lengths and field occurrences with selected TCP, HTTP, CONNECT,
MQTT and DNS event totals. The CONNECT comparison disables HTTP body
reassembly to measure the packet that completes the response headers.
The DNS trace includes two queries completing in one packet. A generated
[long SSE stream](../benchmarks/capture/Makefile) packs 32,768 events
into 256 completing packets and checks their byte totals.

[Numeric interval measures](measures.mk) compare sums, counts and
extrema with TShark's `io,stat` for repeated DNS TTLs and Linux TCP data.
They also check three payload measures on one clock, coalesced messages,
negative and untimed bins, flow selection, per-clock independence and
unsigned overflow across PCAPNG sections. The [long SSE test](../benchmarks/capture/Makefile)
sums 7,733,248 data bytes across 32,768 events.

[Fractional intervals](fractional.mk) compare both packet and TCP
views against TShark's `io,stat` at 1 ms, 100 ms and 1.25 s. A binary
PCAPNG interface supplies 1,024 ticks per second. Test observations 102
and 103 ticks on both sides of the origin and retain ten fractional
digits in the resulting Unix boundaries. A second capture uses
one-second ticks and nanosecond bins. It jumps from bin 0 to bin
4,294,967,296,000,000,000 and reports a later unrepresentable index.

Protocol and either-endpoint predicates select single and stacked VLAN
traffic by TCP port and IPv4 or IPv6 address. TShark confirms packet
numbers, repeated IDs and priorities. A second selection covers IPv6
Routing, Fragment and Authentication header presence.

## Proxy tunnels

[proxy-peer.mk](proxy-peer.mk) compares the [captured CONNECT exchanges](proxy-peer.pcap.gz)
from the [proxy tests](../proxy/Makefile) with TShark. The capture covers
only loopback port 30660. The host application talks to tinyproxy, which
allows two local nginx ports and denies a third. TShark with
`-d tcp.port==30660,http -o http.desegment_body:FALSE` identifies the
header completion packet for every status, including the 403 body
split over several packets. The test compares request and response
references, port, 16 visible hellos and all 103 TLS record lengths.
It also replays a complete flow and verifies rejection of incompatible
fields. The test checks for cleartext authorization and cookie fields.

```sh
make inspect
make -f tests/differential/proxy-peer.mk offline
```

For a fresh capture, install the proxy test dependencies plus libpcap
and iproute2 on Linux with user and network namespaces enabled.
The live target starts a private namespace with only loopback up.
The [recorder](proxy-record.sh) wraps the host test inside that
namespace, limiting capture to 1,024 packets or seven seconds.
The existing tests create temporary certificates and check the proxy
and origin logs. Packet numbers and TLS record counts can vary between
runs, so comparisons use TShark on the new capture.

```sh
make -f tests/differential/proxy-peer.mk live
```

## Visible TLS hellos

The synthetic hello.pcap contains two private loopback exchanges from
OpenSSL 3.5.7 in a disposable network namespace. An s_server bound to
127.0.0.1:38443 used a temporary EC P-256 certificate for fixture.test,
no tickets, ALPN h2,http/1.1 and the built-in www handler. Each s_client
verified the certificate and name, offered the same ALPN list and P-256
and exited on stdin EOF. The first required TLS 1.3 and the second TLS 1.2.
tcpdump recorded port 38443 only. No private keys or key logs are needed.

Compare each hello's final packet, role, length, legacy version, cipher
count, visible ALPN, visible supported versions, server cipher and client
host name length with TShark. Check the JSON output omits the hostname.

## TLS response time

Run `make -f tests/differential/Makefile tls-time`. The [comparison](tls-time.mk)
uses TShark message types, ports and packet times to derive first-response
links and durations for two direct handshakes, eight CONNECT tunnels,
three failed connections and one [retry](tls-retry.pcap.gz). It checks
grouping by cipher, target port and alert code, as well as a lost
ClientHello and a timestamp reversal.

Run `make -f tests/differential/tls-time.mk live` on Linux with OpenSSL,
libpcap, iproute2 and user and network namespaces available. An isolated
client offers a key share for its first group. The local server selects
the next mutually supported group and requests another ClientHello.
A successful HTTP exchange confirms that both peers completed the
handshake. The capture contains no session keys.

## Stream diagnostics

Run `make -f tests/differential/stream-expert.mk` after building the
inspector. The [comparisons](stream-expert.mk) check OpenSSL fatal
alert values, nghttpd cancellation and Unbound replies with two
indistinguishable questions. [Generated streams](stream-expert.awk)
exercise a partial record at EOF, a FIN while incomplete and a
malformed length immediately after an event in the same TCP packet.
The [certificate checks](certificate-peer.mk) distinguish a damaged
list from a decoder limit.

## TLS controls

[tls-controls.mk](tls-controls.mk) compares frame numbers, streams,
visible alert levels and descriptions with TShark on an [OpenSSL
sample](tls-controls.pcap.gz). Three local handshakes fail with alert
70 (protocol version), 120 (ALPN mismatch) and 48 (unknown issuer).
Offline variants check a valid warning with a zero description and a
malformed alert. The hello fixture checks TLS 1.2 and TLS 1.3 CCS
markers and suppresses both encrypted TLS 1.2 alert payloads.

Run `make -f tests/differential/tls-controls.mk offline` after building
the inspector. The `live` target creates temporary credentials, starts
OpenSSL in an isolated loopback namespace, verifies drop counters and
removes the private key. It needs Linux user and network namespaces,
OpenSSL, libpcap and iproute2.

## Visible server certificates

[certificate-peer.mk](certificate-peer.mk) compares each server certificate
with TShark and reads the exported DER with OpenSSL. The existing hello
sample supplies a one-entry TLS 1.2 chain and an encrypted TLS 1.3 refusal.
The [two-entry sample](certificate-peer.pcap.gz) splits one handshake
across four records using OpenSSL 3.5.7 and a 512-byte fragment size.
The test checks the encoded versions, lengths, serial widths, exact DER
bytes and TCP provenance under a 6 MiB stack. It rejects a TCP gap, invalid
selections and a malformed second envelope even when selecting the first.
The separate one-pass cursor compares list sizes, counts and leaf lengths
with TShark, including replay through `--large`. A damaged DER tag leaves
opaque framing intact. Inconsistent and oversized length prefixes must
produce separate summary counters and no completed list fields.

Run `make -f tests/differential/certificate-peer.mk offline` after building
the inspector. The `live` target recreates the test with temporary keys,
an isolated loopback interface, OpenSSL, libpcap and Linux user and network
namespaces. It checks zero drops, compares the exported bytes with the
peer's original certificates and deletes the temporary keys.

## UDP extension evidence

The hand-assembled NTPv4 capture uses two 90-byte Ethernet frames with
IPv4 checksum 0xb669 and absent UDP checksums. TShark verifies the first
four header fields by value. For the remaining nine fields, request raw
bytes with `@` to avoid presentation differences in signed exponents,
fixed-point numbers and timestamps. The reference normalizer keeps both
32-bit halves of each timestamp exact. Compare protocol hierarchy,
captured lengths and layer offsets as for the other fixtures. A separate
TSV comparison selects the stratum-2 server response via protocol
presence, mode and stratum.

The four STUN messages were assembled independently in Ethernet/IPv4 UDP
frames. The common transaction ID and isolated XOR-MAPPED-ADDRESS vectors
come from RFC 5769 sections 2.2 and 2.3, with outer lengths adjusted. The
request fingerprint 0xfdf6ae02 uses the gzip CRC of the 20-byte header
XOR 0x5354554e. The last packet has error 420. TShark provides the
decoded addresses and port while the wire bytes remain masked. Compare
both address families by value and by CIDR filters. The mapped IPv6
fixture has eight nonzero groups and the reference check requires that
shape. These four packets test individual observations, not pairing.

## Exporting captured bytes

[Payload checks](payloads.mk) compare exact TCP and UDP cells with
TShark on DNS, QUIC, MQTT, HTTP and Cathedral traffic. Truncated PCAPNG
records cover captured prefixes and missing transport data. A shortened
UDP length leaves the remaining frame visible only in `frame.bytes`.
The DNS and HTTP stream tests compare the original completion packet's
payload, including when more than one segment supplied the message.
[Capture checks](../benchmarks/capture/Makefile) exercise fields larger
than the line buffer on a 4 MiB stack.

## DNS fallback after truncation

Run `make -f tests/differential/Makefile dns-fallback`. The
[guest samples and comparison](dns-fallback/README.md) cover a split
TCP answer with TC still set, no response, partial framing, incomplete
and competing UDP observations, ID changes and exact delays.

## From a DNS answer to a connection

Run `make -f tests/differential/Makefile joins` after `make inspect`.
The [19-packet fixture](joins.pcap) contains synthetic raw IPv4 and IPv6
frames assembled independently of Omega. [The reference](joins.awk)
uses TShark's packet IDs, DNS transaction links, address and TTL lists,
and microsecond timestamps to calculate live candidates for each SYN.
[The check](joins.mk) also compares the DNS delays and
`tcp.analysis.initial_rtt` to the [inspector rows](../../tools/inspect/guides/joins.md).

SYN 3 follows a CNAME whose TTL is shorter than the address TTL. SYN 8
has two live candidates, one from the same tick. SYNs 9 and 10 land at
the two expiry boundaries. An unpaired answer, a different client and
a midstream packet exercise three missing evidence cases. Packets 15
through 19 form a complete IPv6 exchange. A PCAPNG conversion checks
stream selection on standard input, and repeated records fill the
answer table while preserving the first connection.

Run `make -f tests/differential/Makefile http-joins` for [first HTTP
response headers](../../tools/inspect/guides/http-joins.md).
[The recipe](joins-http.mk) disables TShark body reassembly to compare
request and response completion packets, methods, codes and delays for
both guest address families and nine proxy connections. A [synthetic
trace](joins-http.awk) adds interim responses, DNS media and input
that must remain private. editcap checks exact export membership.
Negative cases cover duplicate Host fields, conflict, resource pressure
and incomplete selections.

Run `make -f tests/differential/Makefile tls-joins` for a [TLS service trace](../../tools/inspect/guides/joins.md#follow-the-first-tls-response).
The [generator](joins-tls.awk) places visible TLS records from the
isolated [control fixture](tls-controls.pcap.gz) behind synthetic DNS and
TCP packets using text2pcap. This assembly tests passive evidence only.
Checksums are placeholders. TShark independently decodes question and
response, TCP RTT, split handshakes and SNI. Compare completion packets
and measured times. [Additional checks](joins-tls.jq) cover conflicting
and repeated names, expiration, loss, partial messages, fatal alerts and
backward timestamps. A 65-way partial-hello workload tests exhaustion.
The original OpenSSL control and retry captures are checked separately.

Run `make -f tests/differential/Makefile tls-evidence` to compare
[packet identities](tls-evidence.jq) to an editcap selection. A
ClientHello spans two TLS records and three TCP segments. TShark
recovers both completions and two duplicate segments on a control
connection. For a repeated prefix carrying fresh bytes, the test uses
the exact packet set and reopens the export. The same recipe checks
ambiguous and missing DNS, rejected overlaps, reordered packets, an
ACK-only stream, truncation of history and both TLS resource limits.

Run `make -f tests/differential/Makefile service-times` to compare
[service phase counts and percentile bounds](service-times.jq).
The first connection's six durations come from TShark timestamps.
Ambiguous names must leave only the independent TCP and TLS samples.
The same recipe checks a missing port and a constrained TLS workspace.

`make -f tests/differential/Makefile service-groups` checks all six
[phase groupings](../../tools/inspect/guides/joins.md#group-phases-by-an-opening-packet-field).
Compare the first final HTTP response per connection with TShark on
the IPv6 guest capture. A 257-section capture checks that omitted
group keys still contribute to global counts and produce exit 4.

## Conversation selection and opening timing

[conversations.jq](conversations.jq) reconstructs five inputs from
TShark stream IDs and packet fields. It checks both endpoints, per-direction
counts and sizes, truncation, clock range, and TCP initial RTT on the
clean SYN-to-FIN exchange. A second run selects frame 2 on each input.
The conversation still starts at its original packet and retains both
directions. The STUN fixture keeps three conversations in the table while
emitting only one. A UDP predicate on the TCP fixture emits an empty
selection summary. The independent [capacity check](../../tests/benchmarks/capture/Makefile)
retains the final occupied slot even after an over-budget tuple.

The stream comparison also checks the zero-based number on each
conversation. Selecting TCP stream 1 in the application capture with a
reverse direction test yields the two packets sent from port 443.
Exporting that stream with `--capture` preserves six timestamps, lengths,
sequence numbers and sender ports as compared with TShark. The UDP check
selects the other two STUN streams and verifies that a PCAPNG DNS reply
selected by direction is byte-identical to the field-selected subset.

## TCP analysis example

[sequence.jq](sequence.jq) compares 26 segment rows from four TCP
conversations. Use `tcp.relative_sequence_numbers:FALSE` for raw
coordinates. Check sequence and next sequence, ACK, receive window,
payload length, and TShark's `tcp.analysis.acks_frame`,
`tcp.analysis.ack_rtt` and `tcp.analysis.lost_segment` observations.

In [export.pcap](../../tools/inspect/fixtures/export.pcap), frame 3 starts
at 101 and sends five bytes. Frame 4 returns ACK 106. Both readers map
that ACK to packet 3 with an observed delta of 1 second. The seven-frame
exchange yields six timing samples. In
[tcp.pcap](../../tools/inspect/fixtures/tcp.pcap), packet 2 skips a byte.
The sequence observer reports one gap, two starts below its prior edge
and no RTT. The test does not equate the latter starts with TShark's
heuristic retransmission classifications.

### TCP keepalive probes

After `make inspect`, run `make -f tests/differential/Makefile tcp-idle`.
The [comparison](tcp-idle.mk) covers two isolated Linux traces with
eight probes and eight replies each. It calculates the next sequence
and nanosecond clock difference from [raw fields](tcp-idle.awk).
It also checks the [wrapped sequence and ambiguous reply](tcp-idle.jq)
after removing one ACK. Direct export includes a single known probe
and skips a disputed reference. In both [guest traces](../../examples/streams/#reconnect-after-a-timeout)
the three unanswered probes remain separate from Linux persist traffic.

## IPv6 discovery

The NDP fixture contains four IPv6 packets in classic PCAP. The router
messages use the independent Scapy vectors in
[the NDP wire tests](../../protocols/ndp/tests.omg). The neighbor request
and reply use fe80::1 and fe80::2 with MAC addresses 02:00:00:00:00:01
and 02:00:00:00:00:02. TShark reports all four ICMPv6 checksums valid.
The 23 NDP fields include repeated option type and length occurrences,
link-layer addresses, advertised MTU and prefix lifetimes. A compound
predicate selects rows 2 and 4. The hierarchy comparison folds the
inspector's NDP child into ICMPv6, as TShark groups those fields there.
The inspector still checks every child span and parent relationship.

## ICMP quoted headers

The main corpus includes the quoted IPv6 header inside packet 6 of
[mixed.pcap](mixed.pcap). TShark returns two values for each IPv6 field.
The comparison maps the first value to the outer header and the second to
`icmp.quote.*`. The quoted length includes 40 header bytes. Its status
follows from outer and inner payload lengths. The common hierarchy folds
the child into ICMPv6.

The separate [four-error recording](icmp-quotes.pcap) contains raw IPv4
fragmentation-needed and time-exceeded messages followed by IPv6
packet-too-big and time-exceeded messages. Their quoted payloads cover
eight bytes of UDP, TCP, UDP and a full ICMPv6 echo after Hop-by-Hop
Options. All outer checksums are valid. Compare the complete port,
UDP length, TCP sequence and echo sequence projections with TShark,
plus address, port and identifier selection. The inspector must report
zero TCP or UDP conversations from these four errors.

## Membership expressions

Two typed queries over [mixed.pcap](mixed.pcap) compare with TShark on
port sets, frame number ranges, boolean precedence, negation and IP prefix
sets. The first selects rows 3, 11 and 14. The second selects rows 3–8.
A third check uses the stacked VLAN packet's TCIs, 25389 and 41248, and
requires that the intervening range 26000–41000 match neither occurrence.

## TSV coordinates and metadata

Compare TCP stream IDs, packet numbers, captured and original lengths,
and both ports on the second application flow. The three repeated TTL
spans in the DNS answer fixture must match TShark JSON raw offsets and
lengths. The checks also exercise zero-based occurrence selection,
untimed records, absent fields and section-relative interface IDs.

## Service bindings

[svcb.pcap](svcb.pcap) places three [local Unbound responses obtained
with ldns drill](../../protocols/dns/svcb_cases.omg) in synthetic raw
IPv4 and UDP envelopes. The addresses are documentation addresses. The
first advertises HTTPS ServiceMode with mandatory keys, h2 and h3, port
8443 and both families of hints. The second is an HTTPS alias. The third
is an SVCB with root target, dot and port 853. Compare priorities, key
order, mandatory keys, ALPN lengths and ports with TShark, then compare
target, ALPN and address selection on the first response. The inspector
keeps names and ALPN bytes out of its ordinary JSON tree.

## Comparing aligned captures

The two-input inspector checks reuse `dns-answers.pcap`. Advance the
second answer TTL from 300 to 301, verify TShark's 120,301,600 sequence,
and require exactly one field change attached to that answer. Compare a
valid editcap snaplen cut with a torn container, a timestamp-shifted
PCAPNG rewrap of the mixed fixture, and missing or extra DNS packets.
Replace one ALPN byte in the service-binding fixture and verify TShark's
updated protocol list. The inspector detects a byte difference with no
numeric field or layer change.

## Git packet lines over TCP

Run `make -f tests/differential/Makefile git-lines` to check
[a ref listing and clone](git/) against TShark. The live fixture uses
only a synthetic repository in an isolated loopback namespace.

## RESP2 over TCP

[The Redis comparison](resp/) checks a split command, pipelined replies,
binary values and nested arrays against TShark and real peer bytes.
Run `make -f tests/differential/Makefile resp`.

## MQTT over TCP

[mqtt.pcap](mqtt.pcap) contains one complete synthetic client connection
from the Omega MQTT broker lab. Mosquitto 2.0.21 bound 127.0.0.1:19883
in a fresh network namespace with only loopback up. tcpdump captured that
port. TShark extracted tcp.stream 1 into classic PCAP, excluding the
independent witness connection. The 35 frames contain 23 control packets
covering all 14 MQTT 3.1.1 types. This sample has one unit per payload
segment. Keep the original bytes, including loopback checksum offload.

[mqtt.jq](mqtt.jq) compares direction, packet provenance, unit sizes,
control types, packet IDs, publication and subscription QoS, reply codes
and lengths of names and message data with TShark. Require both TCP
directions to finish cleanly. Split and reordered CONNECT, an incomplete
control packet at FIN and a rejected MQTT 5 conversation are separate
pure stream tests.
The complete-direction profile must also match the TShark reference and
produce identical control rows. A WebSocket exchange presented as MQTT
must emit no control records and leave broker data unpaired.

### MQTT reply timing

Run `make -f tests/differential/Makefile mqtt-pairs`. TShark supplies
control types, IDs, direction, QoS and timestamps. The independent
[reference calculation](mqtt-pairs.awk) derives original and preceding
packet numbers, per-sender control numbers and exact elapsed times.
Compare all 12 reply stages of the self-publishing client and 11 more
stages from separate Mosquitto connections. [The tests](mqtt-pairs.mk)
also check a backwards timestamp, packet loss and a client DUP flag
while the broker uses the same ID. A length-preserving edit introduces
17 unacknowledged requests. These negative cases intentionally leave
packet checksums unchanged. The inspector runs with a 4 MiB stack.

### MQTT exchange capture

Run `make -f tests/differential/Makefile mqtt-exchanges`. For both
protocol levels, [the comparison](mqtt-exchanges.mk) gets each
publisher's segments and control packet IDs from TShark. Selecting
any one stage must reproduce the same editcap bytes. The large fixture
has a split QoS 2 publication in each direction on separate connections.
The smaller bidirectional sample reuses IDs concurrently. It also
exercises terminal replies in reverse order.

Additional copies change only fixture bytes to exercise two publications
in one segment, a duplicate and a negative MQTT 5 PUBREC. The negative
case extends the final packet and updates the PCAP, IPv4 and MQTT
lengths. The tests parse these deliberately modified captures offline
without transport checksum validation. Both isolated Mosquitto recipes
also compare exchange bytes against fresh traffic.

### MQTT 5 control packets

Run `make -f tests/differential/Makefile mqtt5-events`. The
[synthetic trace](mqtt5-peer.pcap.gz) includes a Mosquitto subscriber,
a publisher using QoS 2 and a small client that uses a topic alias twice.
A final MQTT 3.1.1 connection tests protocol isolation. The
[comparison](mqtt5-peer.mk) checks TShark control types, lengths,
properties, aliases, topic lengths and resolved names for 21 controls.
It checks bounded and complete follow results, grouped response
samples and version refusal. It compares all four exported messages and
their topic bytes against the independent trace. A modified final
publication with an unknown alias must block even an earlier export.

To capture a fresh trace on Linux, run
`make -f tests/differential/mqtt5-peer.mk live`. This requires
Mosquitto and its command clients, libpcap, iproute2 and permission
to create an isolated user and network namespace. The peers run
on private loopback only. The script checks delivery, packet counts
and drops before comparing results.

### MQTT publication export

Run `make -f tests/differential/Makefile mqtt-messages` to compare
sender, QoS, packet ID, topic and payload bytes in the six PUBLISH
records above. The additional [Mosquitto sample](mqtt-peer.pcap.gz)
uses separate subscriber and publisher connections. Compare a
131081-byte binary payload and a UTF-8 topic with TShark reassembly in
both directions. Check the first and last TCP source packets, a retained
empty publication and refusal of MQTT 5 bytes.

The [peer test](mqtt-peer.mk) recreates this trace with
`make -f tests/differential/mqtt-peer.mk live` on Linux. It requires
Mosquitto, mosquitto_pub, mosquitto_sub, iproute2, libpcap and unprivileged
user and network namespaces. The broker and capture run exclusively
on the new namespace's loopback port 19883. The subscriber independently
checks the received body against the file supplied to the publisher.

## Complete exchanges

[Event checks](events.mk) compare TShark's `http.time` with completion
delays from two HTTP/1.1 connections sharing the same ports. A 46 ms
threshold and stream number select one response. Replay also checks
the first copy of a retransmitted Cathedral response. Changing a packet
clock tests the difference between zero and unavailable elapsed time.
The DNS profile compares `dns.time` for two queries completed in the
same segment with answers returned in reverse order. A missing segment
and ambiguous duplicate queries must leave the duration absent.

Run the same TShark transaction comparison on both DNS follow modes.
The complete profile orders records by the first packet covering all
preceding bytes. Reuse the HTTP object exchange for paired HTTP framing
and compare its split chunked body against the object sizes.

[closed-ws.pcap](closed-ws.pcap) takes the first eight synthetic packets
of [application.pcap](../../tools/inspect/fixtures/application.pcap)
and adds two hand-encoded FIN/ACKs at sequences 177 and 156. Check every
IP and TCP checksum with TShark, then compare WebSocket frame opcodes,
payload lengths and packet origins after the upgrade.

### WebSockets over HTTP/2

The [extended CONNECT comparison](websocket2/README.md) replays
independent nghttp2 and ws peers with a refused stream and a normal
GET interleaved with two WebSocket tunnels. It checks every frame in
both directions with TShark. Run
`make -f tests/differential/websocket2/Makefile` after building the inspector.

### WebSocket message export

[Replay the websocketd recording](ws-peer.mk) with
`make -f tests/differential/Makefile websocket-messages`. The
[private loopback sample](ws-peer.pcap.gz) contains static test masks
and synthetic text. A ping interrupts a fragmented text message.
The ping mask itself crosses TCP segments. Compare frame counts,
reassembled lengths, source packets and exported bytes in both directions
against TShark. A second fixture checks that a gap or invalid trailing
UTF-8 blocks export even for an earlier complete message.

To recreate the exchange on Linux, install websocketd, socat, iproute2,
libpcap and the ordinary capture tools. Run
`make -f tests/differential/ws-peer.mk live` where unprivileged user and
network namespaces are available. Only the new namespace's loopback
interface is active. The local server runs `/bin/cat` on port 30954.

## Complete record cursors

For the TLS hello exchanges and cleartext HTTP/2 conversation, compare
`--full` application rows byte-for-byte with the TShark-checked ordinary
follow rows, including frame origins, hello markers and HPACK summaries.
An open synthetic TLS conversation must refuse complete-stream analysis.
The [large-record workload](../../tests/benchmarks/capture/README.md#complete-tls-record-stream)
extends this comparison to 1024 outer TLS records.

## QUIC long headers

Run `make inspect && make -f tests/differential/Makefile quic`.
[The capture](quic.pcap) contains only traffic generated between Debian
ngtcp2 GnuTLS client and server processes on 127.0.0.1 port 443 in a
disconnected network namespace. Each client requested a synthetic page
and received HTTP status 200. tcpdump reported 14 captured packets and
zero drops. No TLS keys or session logs accompany the capture.

The [comparison](quic.mk) checks the first long header in all six
matching datagrams against TShark 4.4.19 with name resolution disabled.
Translate version hex to decimal and true/false to 1/0. Compare the two
version-specific type fields separately. This is a dedicated comparison
outside the shared numeric-field count.

A second check compares **all ten** long headers, preserving multiplicity,
to [receive-side ngtcp2 observations](quic.received). Extract the final
three fields of each peer log line matching `pkt rx .*version=.*type=`
and sort in the C locale. These rows contain only version, type and
Length. Both peers reported a v2 Initial and Handshake in the exchange
at frame 10. In this capture TShark 4.4.19 emitted only the first long
header there. The 79-byte Initial starts at frame byte 42. The second
header starts at 121, its version at 122. The server recorded Length
values 32 and 74. The inspector reports packet sizes 79 and 120 and stops
at the following short header.

To repeat with fresh traffic, use a private network namespace containing
only loopback, a fresh test certificate and a synthetic public directory.
Start `gtlsserver -d public 127.0.0.1 443 leaf.key leaf.pem` and capture
only this exchange on loopback. Run `gtlsclient --exit-on-all-streams-close
-v v1 127.0.0.1 443 https://127.0.0.1/index.html` and repeat with v2.
IDs, sizes and packet grouping can change. Regenerate the independent
observations and verify offsets before updating the fixture.

### Shared QUIC ports and path changes

Run `make -f tests/differential/Makefile quic-joins`. [The check](joins-quic.mk)
compares 14 attempts in [the loopback recording](quic-paths.pcap.gz)
with the independent [header](quic-flight.awk) and [attempt](quic-attempt.awk)
readers. TShark supplies timestamps and UDP bytes with its QUIC dissector
disabled. Observations use the visible version, long-header type,
connection ID bytes and lengths, Initial token length and encoded packet
lengths. Reports omit ID and token values. No key log or decryption is
used. Nothing in a short header establishes connection continuity here.

Run `make -f tests/differential/Makefile quic-evidence` to compare
complete first-flight datagrams against `editcap`. The header reader
selects each attempt through its first server Handshake. Separate
short-only handoff paths stay out of the export. The
[synthetic cases](joins-quic.awk) also check a coalesced short suffix,
clipped datagrams, ID conflicts on one of two interleaved attempts,
multiple DNS answers, version ambiguity and exhaustion of the packet list.

The recording contains 357 packets, with zero drops reported by tcpdump.
It used a fresh Linux network namespace with only loopback, disposable
certificates and synthetic requests for `fixture.test`. To reproduce
the workload, compile the HTTP/3 [shared UDP fixture](https://github.com/CathedralOS/Network/tree/61179cdac35ae13ee46ea512d47d7585d9d98731/tests/http3/shared)
and [handoff and rebinding fixtures](https://github.com/CathedralOS/Network/tree/18c5163a3fd13e4e9531f8fb36b918df0cf02c87/tests/http3/handoff)
with their quiche provider. Run the following steps entirely inside a
new `unshare --user --map-root-user --net` shell.

1. Bring up only `lo` with `ip link set lo up`. Start
   `tcpdump -p -n -i lo -B 4096 -s 0 -U -w paths.pcap 'udp and (port 35441 or port 35448)'`.
2. Run the shared client portion of `tests/http3/Makefile` with its
   ephemeral CA, ngtcp2 servers and `shared/peer.awk`. The proxy-free
   lab observed four distinct client IDs on each of two UDP endpoints.
   Run `make -f tests/http3/handoff/Makefile peers` with no denial
   server. It checks IPv4 and IPv6 success, loss and limit cases.
3. Stop tcpdump with SIGINT. Check its drop count and use
   `gzip -nc9 paths.pcap >quic-paths.pcap.gz`. Only the compressed
   capture is retained. Port assignments, counts and timestamps may
   vary with scheduling. The comparison checks the loopback addresses,
   service ports and observable outcomes.

A separate [synthetic trace](joins-quic.awk) uses placeholder packet
bodies and a dummy Retry suffix. It exercises TTL boundaries, competing
Retry IDs, version ambiguity, source changes and history pressure.
[Expected results](joins-quic.jq) preserve original packet identities.
These examples use [DNS joins](../../tools/inspect/guides/quic.md#compare-previous-dns-answers).

Run `make -f tests/differential/Makefile quic-phases` to compare
[first response and Handshake groups](../../tools/inspect/guides/quic.md#compare-quic-service-phases)
to the independent attempt timings. The recipe also distinguishes
Retry from a later server Initial, checks missing DNS, short-only
flows and over-limit history and verifies grouped IPv6 addresses.

### QUIC connection attempts

Run `make inspect && make -f tests/differential/Makefile quic-flight`.
The [fixture](quic-flight.pcap.gz) holds 87 packets and zero reported
capture drops from the [DNS over QUIC lab in #354](https://github.com/CathedralOS/Network/pull/354).
The Omega test client and synthetic peer used ephemeral credentials in
an isolated network namespace. Capture was restricted to loopback and
UDP ports 18853–18855. This trace contains no kdig traffic. Port 18853
exercises both address families, 18854 uses an incompatible ALPN and
18855 has a silent peer. The peer setup establishes those conditions.
Visible headers alone cannot prove why a connection stopped.

The [comparison](quic-flight.mk) disables QUIC in TShark, passes UDP
bytes, frame times and conversation IDs to a separate [header reader](quic-flight.awk)
and compares all 96 clear long headers across both fixtures. It checks
version-specific packet types, per-datagram byte offsets, attempt numbers
and timing in microseconds. Eight conflicting server IDs remain unlinked.
Additional checks exercise latency groups, interval totals, filtered
capture output, malformed observations and exhausted history under a
4 MiB stack. No keys or decryption are required.

The [routing check](quic_routes/main.omg) also compares all 87 UDP
payloads with independently computed destination spans, packet counts,
terminal short headers and trailing zero lengths. The fixture gives
short headers a known width by receiver (16 bytes toward quiche, 18
toward the server). In 24 Initial datagrams quiche filled the remainder
with zeros up to 1200 bytes. The comparison passes the original bytes
through unchanged.

A [second comparison](quic-attempt.awk) checks all twelve attempt
summaries against these clear headers and TShark frame clocks. Check
the last selected attempt after filling all 32,768 entries from offline
copies of the first Initial with varied UDP source ports and client
IDs. These synthetic copies omit checksum repair and never leave the
test pipe.

## Latency distributions

[latency.mk](latency.mk) checks the HTTP and DNS over TCP distributions
against TShark's elapsed seconds. It also repeats the HTTP object
capture with 32 distinct response times from 10,000 to 10,031 µs.
All fall into one histogram bucket. The test compares the endpoints
and verifies that the actual p50, p95 and p99 from sorted TShark
measurements lie in the reported bounds. Missing evidence, regressed
clocks, ambiguous matches, empty filters and replay use the same paths.
The [long HTTP benchmark](../benchmarks/capture/README.md) checks that
an interim reply cannot contribute an extra latency sample.

The UDP check compares the three matched responses in [joins.pcap](joins.pcap)
to TShark. One response has no matching request. A duplicated query
in another trace must keep its response ambiguous. A two-section
PCAPNG combines the same six-microsecond delay from a microsecond and
a nanosecond clock. Both measurements must share a histogram bucket.

The TCP check compares TShark's `tcp.analysis.initial_rtt` values and
ACK packet numbers for nine [proxy connections](proxy-peer.pcap.gz)
and the two complete handshakes in [joins.pcap](joins.pcap). Repeating
a SYN or SYN-ACK makes the opening ambiguous. An earlier ACK timestamp
leaves an untimed opening. None of these three cases supplies an RTT
sample. A filter matching only later packets still selects the entire
opening exactly once.

```sh
make -f tests/differential/Makefile latency udp-latency handshake-latency
```

## Exact time selection

[Clock checks](clock.mk) compare TShark's selected frame numbers and
decimal Unix timestamps for a half-open interval against the
[mixed-clock fixtures](../../tools/segments/fixtures/). They cover
big-endian nanosecond PCAP, two PCAPNG sections, signed offsets and
binary resolution. A separate fixture has an untimed packet and a
timestamp at 56.5029296875 seconds. Check its exact value independently
because TShark's `frame.time_epoch` exports nine fractional digits.

## Stream field IDs above 255

Run `make -f tests/differential/Makefile event-fields`. The
[comparison](event-fields.mk) takes TLS lengths and HTTP/2 DATA
lengths from TShark, adds the respective header widths and independently
subtracts the final status time from each completed transfer. It compares
two concurrent nghttpd responses, zero-duration trailers, projections,
field comparisons, frequency counts and interval sums under a 4 MiB stack
limit. See [capture benchmarks](../benchmarks/capture/README.md#stream-field-cost)
for split records and a larger workload.

## One query across both HTTP versions

The [mixed web comparison](web-mixed.mk) combines independent HTTP/1.1
and HTTP/2 PCAPNG sections and joins TShark request evidence to all
status blocks. A single filter can select successful GET and PUT
responses across both ports. [Same-port traffic](web-mixed.awk)
interleaves a split POST method, HTTP/2 preface, SETTINGS and
CONTINUATION. A 102-connection replay checks that provisional parser
scratch is released after each choice. [Exchange export](web-capture.mk)
checks both bodies and all contributing TCP segments against TShark,
including 11 original packets in two capture sections. It also verifies
that incomplete exchanges and exhausted frame history withhold output.

[Stream diagnostics](web-expert.mk) compare a lost segment, retransmission
and nghttpd cancellation to TShark. They also distinguish evicted history
from a retained disagreement and check the first failing record after
a large body or a [split invalid HPACK block](web-expert.awk).
Run them with `make -f tests/differential/web-mixed.mk`.

[Transfer timing](web-transfers.mk) uses TShark twice, with and without
HTTP/1 body desegmentation. [The comparison](web-transfers.awk) identifies
request headers, response headers and final body packets independently.
It verifies all six transfer lengths and timing deltas, then checks
percentile ranks and endpoints and the mean by final status. A
[split POST](web-split.awk) separates the request header from the upload,
adds an informational response and tests a reversing clock.

[Large mixed transfers](web-long.mk) compare a 1,048,577-byte HTTP/1.1
chunk across a split CRLF and trailer with a multiplexed nghttpd peer.
Compare body sizes and each large response byte with TShark's exports.
The same HTTP/1.1 message
framed by FIN must complete on the closing packet. Corrupting the
delimiter after the large chunk must leave the transaction pending.

[Filtered object export](web-object.mk) compares six response bodies
with TShark, including interleaved HTTP/2 streams and the PUT echo.
[Synthetic failures](web-object.awk) cover a conflicting retransmission,
missing FIN, short and malformed suffixes and an exhausted catalog. On Linux
with strace, run the following commands to change the last chunk of a
disposable copy during the last preflight. A second run changes the
first chunk after preflight but before the first range read for output.
Expect exit 18 and an empty output file in both cases.

```sh
make inspect
make -f tests/differential/web-mixed.mk
make -f tests/differential/web-object.mk change
```

## HTTP/2 response timing

[http2-timing.mk](http2-timing.mk) replays a [private loopback
exchange](http2-timing.pcap.gz) with nghttpd. The client opens stream 1,
fetches two small files on streams 3 and 5 and cancels stream 1. A
CONTINUATION finishes the last request. Both responses have trailing
HEADERS. [The reference](http2-times.jq) selects final status fields
from the full TShark frame tree, keeping responses in a shared packet
separate. Compare request packet IDs and response times exactly. The
`--latency` cases compare per-stream means with those times, group
concurrent replies by status and distinguish absent timings from excluded
DATA and trailer events. This
also runs on the large nghttp peer transfer below, where the second
response completes first.

Run `make -f tests/differential/http2-timing.mk offline` or use the
`live` target with nghttpd, iproute2, libpcap and Linux user and network
namespaces. Offline mutations remove a request, reverse timestamps and
reuse a stream ID. They check that affected streams lose the appropriate
links while independent exchanges remain visible.

## HTTP/2 object integrity

[http2-objects.mk](http2-objects.mk) checks both multiplexed responses
against TShark's HTTP object exporter. The input is the local nghttp2
fixture in the inspector tests. The harness edits copies in the build
directory. It leaves transport checksums untouched. These comparisons
exercise application evidence, independent of checksum validation.

Each mutation affects only stream 15 in packet 10. Setting an indexed
HPACK reference to zero leaves TShark with one decoded status. Raising
the declared length to eight leaves seven observed DATA bytes. Clearing
END_STREAM removes the last completion signal. The inspector refuses
the entire catalog and both individual exports in all three cases.
Removing a TCP FIN separately tests incomplete transport evidence.

### Large HTTP/2 peer transfer

Run `make inspect` then `make -f tests/differential/http2-peer.mk`.
The default target expands [a local capture](http2-peer.pcap.gz)
with gzip. Its only endpoints are loopback peers and its files are
repeated ASCII A and B bytes. The [test](http2-peer.mk) compares the
catalog's DATA counts and lengths with TShark per stream, then compares
both bodies with TShark's HTTP object exports and the original patterns.
The inspector runs with a 3,072 KiB stack.

| Stream | Nonempty DATA frames | Exported bytes |
| ---: | ---: | ---: |
| 1 | 321 | 1,310,720 |
| 3 | 81 | 327,719 |

For an independent exchange, run
`make -f tests/differential/http2-peer.mk live` on Linux with unprivileged
user and network namespaces, libpcap, iproute2, nghttp and nghttpd.
Set `NGHTTP` and `NGHTTPD` to override the executable paths. The optional
target creates a fresh network namespace with only its own loopback
link, serves the synthetic files on 127.0.0.1 port 38082 and records
that port for three seconds or 4096 packets. A 4095-byte per-stream
window keeps many DATA frames in flight over the exchange. The run
fails on reported drops or unavailable isolation. It never falls back
to capturing on the parent interface.

The included capture used nghttp2 1.64.0 with `nghttp -w 12 --no-dep`
and zero reported drops. A second run can change packet boundaries,
stream scheduling and timestamps. Compare the newly observed counts
to TShark on that same file. Keep fresh files under `build/differential`.

### Reused HTTP/2 connection with uploads

Run `make -f tests/differential/http2-upload.mk` to compare the
[loopback capture](http2-upload.pcap.gz) with TShark. Curl 8.14.1 used
one cleartext HTTP/2 connection to nghttpd 1.64.0 on port 38084. The
server echoed a 24,209-byte POST followed by a 49,301-byte PUT. HEAD
returned no body and GET received a 404. The capture contains only
fixture values and no credentials. The recorder reported zero drops.

The [test](http2-upload.mk) compares all four request and response
links in capture order and in file-backed replay. For each method,
editcap copies the packet set identified by TShark, including segments
of a split DATA frame. Compare those bytes to `--capture-exchanges`
and compare `--object` bytes with the TShark reassembled uploads and
replies. Test query strings remain absent from displayed paths.

For a fresh run use Linux with user and network namespaces, iproute2,
libpcap, curl with HTTP/2, and nghttpd with `--echo-upload`.

```sh
make inspect
make -f tools/capture/Makefile build
make -f tests/differential/http2-upload.mk live
```

The target creates an isolated loopback, captures only port 38084 for
three seconds or 4,096 packets and disables curl proxy and config-file
use. It checks one connection, zero drops and the echoed body bytes.
If isolation or capture fails the target stops. Fresh files stay under
`build/differential`.

## PCAPNG file dissection

`make -f tests/differential/Makefile metadata` asks TShark to read
[metadata.pcapng](metadata.pcapng) as a MIME file and dissect the capture
itself. The hand-built fixture has one little-endian and one big-endian
section, each with an interface, an enhanced packet carrying repeated
comments, and a statistics block. The counters include a present zero and
the largest unsigned 64-bit value. Compare eight ordered lists including
the packet drop counts and five interface counters. An independent editcap
fixture covers quotes, tabs, newlines, UTF-8 and a 5,001-byte comment.
Altered copies check invalid text and an unknown interface. The separate
section selection fixture contains a mock secrets block that must stay
out of the metadata stream.

For complete representations see the [optional compressed object check](encoded.md)
with three codings on both HTTP versions and six strict refusals.

## TCP receive windows

Run `make -f tests/differential/Makefile tcp-windows` after building the
inspector. Compare every row for frame number, raw window, scale factor,
effective size, bytes in flight, window full, zero, probe and update.
The [ordinary](window.pcap.gz) and [stalled](stalled.pcap.gz) recordings
contain only synthetic zero bytes on an isolated Linux loopback link.
The capture tool reported zero drops for both. The latter includes a
covered retransmission and two zero advertisements. A one-byte probe is
covered separately by the native and Psi tests.

To produce a similar trace, use a fresh user and network namespace
with just loopback up. Start `capture --loopback 44058 1024 4` there.
Run a local socat TCP listener with receive buffer 2048 on 127.0.0.1
port 44058. Send 160000 zero bytes from a second socat. Give the
listener a stdout pipe with a reader that sleeps 1.6 seconds before
draining. For the ordinary sample send 12000 bytes and use a sleeping
child process as socat's destination. The resulting packet boundaries
and the number of zero advertisements depend on kernel buffers, timer
granularity and scheduling. The checked-in inputs fix those details.

## TCP analysis across conversations

Run `make -f tests/differential/Makefile tcp-analysis` to repeat the
window checks through `--tcp --tsv`. [tcp-analysis.mk](tcp-analysis.mk)
compares packet number, stream, acknowledged frame and RTT on all 368
TCP segments in both window traces, the [proxy recording](proxy-peer.pcap.gz)
and [DNS joins](joins.pcap). Two timing differences are explicit. TShark
links packet 70 in the stalled trace to packet 68 after a retransmission,
and packet 11 in the proxy recording to packet 10 on reset. The
[sequence observer](../../analysis/tcp/sequence.omg) clears those
boundaries. The test verifies both reference values and the absent
inspector fields. It also checks a backward clock, sparse flags, a
port selection retaining stream 7, filter ordering and scope errors.
Every transition on the window and proxy traces must agree for
`--flows 9` and the default capacity. See the [larger workload](../benchmarks/capture/#tcp-ack-evidence-at-scale)
for a comparison of over a million ACK links.

## TCP payload coverage

Run `make -f tests/differential/Makefile tcp-coverage` with TShark,
editcap and text2pcap available. The [comparison](tcp-coverage.mk)
checks IP and TCP checksums in the [synthetic trace](tcp-coverage.hex).
A [byte-by-byte reference](tcp-coverage.awk) uses TShark's raw sequence,
payload and flags for the wrapped connection, a second copy with a
42-byte snap length, both Linux window peers and the CONNECT recording.

Frame 7 bridges three ranges with eight repeated and three new positions.
Frame 9 repeats all four positions despite changed bytes. The sparse
second sender exhausts its eight ranges in frame 20. The third sender
jumps half a sequence space in frame 23. Their later coverage fields
must stay absent. In the Linux stalled recording packet 69 repeats
1,024 positions. The comparison uses observed sequence positions
independently of TShark's retransmission heuristics.

## TCP clocks and selective ACKs

After building the inspector, run the [comparison](tcp-analysis.mk)
with TShark and text2pcap available.

```sh
make -f tests/differential/Makefile tcp-feedback
build/inspect/inspect build/differential/tcp-feedback.pcapng --tcp --where 'tcp.analysis.duplicate_ack || tcp.options.sack.dsack'
```

The [synthetic raw IPv4 trace](tcp-feedback.hex) contains 16 packets
with fixed addresses, sequence numbers, timestamps and option bytes.
Both IP and TCP checksums must verify in TShark. The client timer
wraps from 4294967293 to 1. Frames 7 and 8 duplicate frame 5's ACK.
Frame 9 reports a block below the cumulative ACK. Frame 11 reports a
first block inside the second. Frame 13 changes only the window.

Compare frame and stream numbers, two capture-clock intervals, both
TCP timestamp values, block counts, D-SACK and its two raw edges,
duplicate ACK presence, frame and repeat number. TShark emits a repeated
duplicate-ACK flag on some segments, so the check selects the first
occurrence of scalar fields. All 372 rows on the synthetic, Linux
window, stalled-window and proxy recordings must agree. Extra assertions
cover the backward capture clock, sender counter wrap, ambiguous echo
and withheld ACK RTT after overlap.

## EDNS options

Run `make -f tests/differential/Makefile edns` after `make inspect`.
[The UDP cases](edns.hex) use text2pcap with IPv4 and IPv6. Compare
the three valid records with TShark after normalizing the extended
return code from hex and DO from boolean text. The other six records
cover an option crossing its record boundary, a duplicate OPT, a future
version, an answer-section OPT, a non-root owner and option exhaustion.

The [peer recording](edns-peer.pcap.gz) was made with the live recipe,
Unbound 1.26.2 and a local-only zone. A split TCP length prefix precedes
one EDNS query with the DO bit and three padding bytes. Compare both
messages with TShark and require the exported exchange to include both
query segments. Run `make -f tests/differential/edns-peer.mk live` to
repeat inside a private Linux network namespace with socat and Unbound.
The recorded run needs neither privileges nor a resolver.

## Multicast DNS and service records

After `make inspect`, run `make -f tests/differential/Makefile mdns`.
[Four independent payloads](mdns.hex) become UDP frames over IPv4 and
IPv6 using text2pcap. [Compare](mdns.jq) both questions, cache flush,
SRV, TXT, TTL and address fields with TShark. TShark combines the three
resource sections, so the comparison concatenates them in wire order.
It also converts integer flags to booleans, IN class to hexadecimal
and the known address words to presentation form. The separate tree
and filter checks require the sections to stay distinct.

```sh
build/inspect/inspect build/differential/mdns4.pcapng --tree --where 'dns.srv.port == 8080'
build/inspect/inspect build/differential/mdns6.pcapng --tsv dns.qtype,mdns.qu --where 'dns.qname == web._http._tcp.local'
```

The transport headers are synthetic. The tests establish field and
offset behavior. They exercise no live service. The
`--dns` unicast transaction view skips these packets because unsolicited
announcements and multiple responders do not follow its matching rules.

### Packet diagnostics

Run `make -f tests/differential/Makefile expert`. The [checks](expert.mk)
match four failed checksums with TShark expert items, four ICMP errors
using the outermost type and code, a DNS name error and both zero windows
in the stalled TCP capture. TShark 4.4.19 marks all 169 checksums in that
capture partial. Compare packet numbers when the reference exposes
`tcp.checksum.partial`. The local test always checks the count. The check
also cuts a PCAPNG record and verifies an empty selection, multiple
findings per packet, file offsets and totals. Severity is local policy.
