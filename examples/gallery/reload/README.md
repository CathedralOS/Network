# Revisit a page through a private guest cache

Run two [gallery readers](../) against the same private nginx server.
Each visits its document twice on one HTTP/1.1 connection. Both passes
parse the document again and validate a stylesheet, a badge and a large
poster. The supervisor and media reader have independent caches. A
fresh representation can avoid a GET. A successful 304 still costs
a request and a response header.

## From a link to a body

1. [refresh.omg](../refresh.omg) creates three slots for each reader,
   one per link position. It opens one authorized session with an
   eight-request budget for both visits. The documents always come
   from the server. [Chromatic discovery](../../chromatic/navigation/gallery.omg)
   resolves the actual links and checks every origin.
2. [begin](cache.omg) checks the authorized origin again, serializes
   the unconditioned request and calls the [cache policy](../../../clients/cache/)
   with all effective fields. Each worker has a separate partition and
   omits credentials. Only a fresh decision for that exact variant can
   suppress a network request. A final GET always goes to the wire so
   the client can require EOF and finish the FIN exchange.
3. The [Cathedral client](../../../integrations/cathedral/http/#inspect-the-exact-exchange)
   writes the selected ETag as If-None-Match when required. The cache
   checks the actual request against the original lookup and validator.
   It consumes each pending decision at most once.
4. A 200 requires one matching Content-Type, a fixed body length and
   verified CSS or SVG bytes. A no-store response and a replacement
   200 after a conditional GET are delivered once. A 304 requires a
   matching ETag, no body, no Content-Type override and successful
   variant and policy validation. Any 304 Content-Length must match
   the stored representation. Reuse rechecks the retained bytes
   before the reader can count a successful result.

The private slots hold up to 9216 body bytes each. The application
uses the [existing gallery limits](../README.md#the-local-fixture)
for TCP buffers and deadlines. This is a single-boot test with a
synthetic epoch of 1700000000 seconds plus monotonic guest ticks.
Only an explicit max-age of at most 60 seconds can enable a local hit.
The test has no trusted UTC source, persistent cache, cache sharing,
cross-origin grants or live Internet access.

## Reproduce

Replay the ten compressed private TAP captures from the Network root.
The replay needs the inspector, GNU touch and gzip. It opens no sockets.

```bash
make inspect
make -f examples/gallery/reload/peer.mk replay
```

For live runs first prepare the [gallery prerequisites](../README.md#reproduce).
Use the Network compiler for the staged check. Then select the pinned
guest toolchain for both TAP runs.

```bash
make -f examples/cathedral/Makefile check GUEST=gallery RELOAD=1 IP_VERSION=6
make -f examples/cathedral/Makefile tap GUEST=gallery RELOAD=1 IP_VERSION=4
make -f examples/cathedral/Makefile tap GUEST=gallery RELOAD=1 IP_VERSION=6
```

The staged profile selects [refresh.omg](../refresh.omg) as the consumer.
Five boots use the same binary per family. [nginx](nginx.conf) serves
static files with fixed modification times, ETags and Vary on
Accept-Encoding. Normal conditional replies come from nginx's static
file handler. Two controlled responses exercise replacement and refusal.

| Mode | Server input and expected outcome |
| --- | --- |
| `cold` | No-store on all resources. Each reader makes eight GETs. |
| `revalidate` | Private no-cache on each child. The six conditional GETs receive 304. |
| `fresh` | Short private max-age on the stylesheet and badge. Each reader skips two GETs and validates the poster. |
| `changed` | A conditional stylesheet GET returns a new ETag and a 20-byte rule with the same resolved color. The other four conditional GETs receive 304. |
| `mismatch` | The media reader gets a foreign validator for its badge. It discards the slot and cancels before asking for the poster. The guide finishes all eight requests. Exit 30. |

[The wire checks](capture.mk) compare each request, response status,
ETag and body, including the observed prefix on a cancelled connection.
The inspector exports every completed object and refuses the incomplete
flow. [The live checks](peer.mk) also compare TShark response-to-request
associations, nginx access logs and the guest's delivered-byte and
cache counters. The [pure tests](tests.omg) cover crossed validators,
missing and duplicate ETags, a changed Vary, stale identity, expiry,
no-store and an unauthorized origin.

## Recorded measurements

Both families produced the following totals across two readers and
two visits per reader. Each row used exactly two TCP connections.
HTTP bytes count both directions, including message framing, once per
unique byte. They exclude TCP retransmission, lower-layer headers,
address configuration and DNS. Body bytes are the subset transmitted
in response bodies. The guest verifies the retained representations
separately.

| IPv4 capture | IPv6 capture | GETs | Body bytes | HTTP bytes | GETs saved | HTTP bytes saved |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| [Cold](cold-4.pcap.gz) | [Cold](cold-6.pcap.gz) | 16 | 34196 | 39916 | 0 | 0 |
| [Revalidate](revalidate-4.pcap.gz) | [Revalidate](revalidate-6.pcap.gz) | 16 | 17354 | 23004 | 0 | 16912 |
| [Fresh](fresh-4.pcap.gz) | [Fresh](fresh-6.pcap.gz) | 12 | 17354 | 21636 | 4 | 18280 |
| [Changed](changed-4.pcap.gz) | [Changed](changed-6.pcap.gz) | 16 | 17394 | 23014 | 0 | 16902 |
| [Mismatch](mismatch-4.pcap.gz) | [Mismatch](mismatch-6.pcap.gz) | 15 | 17354 | 22601 | — | — |

The six successful validations save 16,842 body bytes. The conditional
request fields add 184 bytes. Response headers, including cache policy
differences, account for the remaining change. Four local hits save a
further 1368 HTTP bytes over validating every child. The final row
ends early and receives no credit for a skipped request.

These traces come from [Network 7d44cad](https://github.com/CathedralOS/Network/commit/7d44cad9c92e7fad84ed0363608927a5ed4fc8c0)
using the [same pinned guest and peers](../README.md#recorded-boots).
Both families passed 103 native and Psi comparisons before packaging.
Each ELF occupied 527728 bytes. The per-reader structure measured
61368 bytes including three private slots, one session and counters.
It excludes message scratch buffers and the document and link list.

[Network 4ec0348](https://github.com/CathedralOS/Network/commit/4ec0348c6301bfe286b0ebdc971ee459f821d749)
repeated all ten live cases after adding the 304 Content-Length check.
The request counts and all byte totals above matched the recorded runs.
A separate evidence check rejected altered validator, hit count, response
length and cancellation records.
