# Reproduce the release checks

Run from Network on Linux x86-64 with GNU Make, Bash, timeout and a
release Omega on PATH. Set OMEGA_LIBRARY_ROOT to that compiler's
source/library. [CI](../.github/workflows/verify.yml) records the exact
revisions. Pull requests and pushes to main run four suites in parallel.
The required `linux` check succeeds only when all four pass.

| Suite | Coverage |
| --- | --- |
| core | Native and Psi comparisons, source checks, gateway build |
| guest | Cathedral broker, application configurations and four Chromatic guest entries |
| peers | Independent protocol peers, capture comparisons, TURN relay |
| browser | Browser pools, authenticated transports, DNSSEC, QUIC and the pinned Chromatic consumer |

Each suite starts from a clean checkout. Both container suites build
their own peer image and run it without external networking. A failure in
one suite leaves the other suites running so their logs remain available.

Choose [portable checks](#portable-core-and-os-adapter) for a library
change, [hosted peers](#independent-hosted-peers-and-readers) for an
endpoint, [capture comparisons](#captures-and-large-transfers) for an
inspector change or [guest checks](#linux-peers-and-cathedral-guests)
for the standalone stack. [Chromatic](#chromatic-navigation) pins its own
consumer revisions.

## Portable core and OS adapter

```sh
make -j2 verify
make source-check
```

The combined source tree for [TURN history](https://github.com/CathedralOS/Network/pull/411)
and [routed comparison](https://github.com/CathedralOS/Network/pull/413)
passed 906 native/Psi comparisons from 66 test roots and 80 source checks
with Omega b74e4359 and Cathedral cca8bf49. To reproduce that exact tree
from a clean clone with both PR heads available, create a detached worktree
beside the pinned Cathedral and Cryptography checkouts.

```sh
git worktree add --detach ../network-check f1ada3ded746f708d4ff79723fee1a914cd3dfec
cd ../network-check
git merge --no-commit --no-ff 651cdb73d4172c273845e637451f78d72d218432
test "$(git write-tree)" = 06b4b2c4b0840be9c830e5cb6966cc002bed7fad
make -j2 RUN='timeout 420 omega build' verify
make source-check
```

The Cathedral adapter and replay require
the sibling Cathedral checkout. Use `make test` for the standalone roots.
The compiler verifies the source graphs separately. Per-root logs are in
`build/check/<path>/results.log`. A root with no comparisons fails.

The same checkout passed `make -f tests/schema/Makefile` with protoc and
`make -f tests/differential/Makefile compare` with
TShark 4.4.19. The CLI listed 283 field definitions and 721 filter
entries. Of those fields the [numeric map](../tests/differential/fields.tsv)
explicitly compares 197 names in 65 packet rows. Separate checks cover
[DNS service records](../tests/differential/README.md#multicast-dns-and-service-records)
on eight IPv4 and IPv6 frames, [receive windows](../tools/inspect/guides/tcp.md#receive-windows-and-bytes-in-flight)
on 191 TCP frames, and TLS records across conversations. These do not
contribute to the numeric map count. The list lengths are discoverability
metrics. They do not measure protocol correctness or filter compatibility.

The verification target also checks formatting, local UDP and TCP examples,
expected CLI output, [deterministic replay](../tests/replay/) and the
[packet benchmark](../tests/benchmarks/packet/). These exercises use loopback
or offline fixtures. The Frame adapter checks OS types and protocol behavior.
An actual Cathedral boot and service cutover require separate tests.

## Independent hosted peers and readers

Check out [Cryptography](https://github.com/CathedralOS/Cryptography/tree/a4f5f07bf10e8b23375c2cd30e941095aa425db270fcd2e561ac461cbbbe2e78)
as a sibling for pure-Omega TLS 1.3 (`clients/tls13`), WebSocket opening, and authenticated STUN tests. Use the Debian 13 package
list in the workflow. CI runs the matrix with a private loopback interface,
external networking disabled and all container capabilities dropped.
Run the commands serially to keep the fixture ports free.

```sh
make -f tests/peers/Makefile
```

| Reproduce separately | What to inspect |
| --- | --- |
| `make -f tests/schema/Makefile` | [Omega case and field numbers](../tests/schema/) map to an external enum and a oneof. Compare bytes and decoded output with protoc. |
| `make -f tests/peers/Makefile resolver` | [dnsmasq](../examples/resolver/) serves aliases, negative responses and a truncated datagram retried over TCP. |
| `make -f tests/url_interop/Makefile` | [Offline WPT fixtures](../tests/url_interop/) compare browser URLs, redirects and IDNA, including explicit stricter refusals. |
| `make idna psl` | IDNA normalization and public suffix policy use native providers. |
| `make -f tests/https/Makefile` | nghttpd and OpenSSL check ALPN, HTTP versions, wrong trust or name, gzip, cancellation and concurrent transfers. |
| `make -f tests/native_https/Makefile check` | 6 non-root nginx vhosts serving 2-cert ECDSA P-256, ECDSA P-384, and RSA-2048 chains check both [hosted/unified](../hosted/unified/) (zero `libsoup`) and [hosted/native_https](../hosted/native_https/) (`pure_https`, 100% static ELF, zero OpenSSL, zero `libsoup`, zero `libc`) across HTTP/1.1 + HTTP/2 (`ALPN h2`), persistent keep-alive and multi-stream reuse, 4-slot multi-origin pooling (LRU eviction, protocol/trust-anchor/cipher/UTC isolation, `Connection: close` retirement, `sweep_expired`), all 3 TLS 1.3 suites, 24,576-byte uploads, and trust/SAN/expiry/header refusals under `ulimit -s 3072`. |
| `make -f tests/native_http3/Makefile check` | Five independent local `aioquic` HTTP/3 origins serving 2-cert ECDSA P-256, ECDSA P-384, and RSA-2048 chains check [hosted/native_http3](../hosted/native_http3/) (`pure_http3`, 100% static zero-BSS ELF, zero `libquiche`, zero OpenSSL, zero `libc`) across `GET`/`HEAD`/`POST`(1024B)/`PUT`/`DELETE`(204), 6-stream persistent single-connection reuse (`0, 4, 8, 12, 16, 20`), 24 KiB streaming download (12× 2 KiB QUIC sliding-window ring + live `MAX_DATA`/`MAX_STREAM_DATA` updates), 16 KiB streaming POST upload & echo, 4-slot multi-origin connection pool with trust/UTC/grant/version isolation, LRU eviction, and single-use SNI+port+version+trust-bound RFC 8470 0-RTT ticket cache across two independent origins, live `v2 -> VN -> v1 + Retry + KeyUpdate`, and CA/SAN/UTC/entropy/header/4 KiB buffer `LIMIT` refusals under `ulimit -s 3072`. |
| `make -f tests/streaming/Makefile` | nginx, OpenSSL and nghttpd check 1,048,583-byte incremental POST and PUT, stalled upload backpressure, gzip, Brotli, deflate, Zstandard over HTTP/1.1 and HTTP/2, read deadlines and consumer cancellation. Uses brotli, zstd and pigz. |
| `make -f tests/proxy/Makefile trace` | [Ordered proxy pages](../tests/proxy/pages.omg) and single GETs through tinyproxy to nginx. Compare both logs, all ten TCP connects and closes, plaintext CONNECT headers and selected cookie delivery. |
| `make -f tests/proxy/secure/Makefile trace` | [Authenticated CONNECT](../hosted/routed_https/#authenticated-https-proxy) uses nginx with libnginx-mod-stream, tinyproxy and separate roots. Checks nine proxy connections and closes, missing ALPN, wrong trust, a refused credential, consumer cancellation and a timeout after partial delivery. |
| `make -f tests/proxy/Makefile document` | Five more CONNECTs cover [linked resources](../tests/proxy/discovery.omg), credentials, refusal of a foreign tail before any child, cancellation and a closed tunnel. |
| `make -f tests/http_retry/Makefile trace` | nginx checks single-attempt requests on 421 across buffered, batched, POST and WSS paths and enforces read limits for slow 401 and 407 bodies. socat verifies no duplicate CONNECT on a persistent proxy connection. |
| `make -f tests/eventsource/Makefile trace` | nginx checks HTTP/2 event delivery, gzip, UTF-8 resume IDs, cancellation, changed grants, explicit redirect approval, resume ID isolation, pinned GET and PUT, browser cookie rotation, invalidation after leaving the origin and 35 closed connections without DNS fallback. |
| `make -f tests/native_eventsource/Makefile trace` | 100% static pure-Omega [native EventSource](../hosted/native_eventsource/) (`not a dynamic executable`, zero `libsoup`, zero OpenSSL, zero `libc`) verified across 23 live `nginx` HTTP/1.1 + HTTP/2 and chunked TLS 1.3 cases (IPv4/IPv6, 2-cert ECDSA P-256/P-384 & RSA-2048 chains, all 3 AEAD suites, 3-step `Last-Event-ID` resume + `retry:` + `204` stop, mid-field chunked streaming, real-time early cancel, refusals, and 27/27 cleanly closed sockets under `ulimit -s 3072`). |
| `make -f tests/doh/Makefile` | Unbound answers A, AAAA, aliases and negatives over HTTPS. nginx and fixture logs check wrong trust, media, redirects and invalid DNS payloads. |
| `make -f tests/pool/Makefile` | nginx checks session-scoped HTTP/1.1 and HTTP/2 transport reuse, ordered cookies, timeouts, isolation and document discovery. The `trace` variant checks all 21 connects and closes, including one connection carrying 1024 separate submissions. |
| `make -f tests/scheduled/Makefile trace` | Five GETs share one pinned HTTP/2 connection. Verify per-slot cancellation, deadlines, 421 isolation, cookie and HSTS commit and a declined sixth job. |
| `make -f tests/resources/Makefile` | nginx verifies six CSS requests on one HTTP/2 connection, independent byte limits and cookie state across pages. |
| `make -f tests/navigation/Makefile` | Verify private session reuse, cookie selection, status 304 and redirect authorization. |
| `make -f tests/browser_stream/Makefile trace` | nginx HTTP/2 checks IDNA, HSTS, credentials, POST Origin, WebDAV PUT, a gzip stream, cancellation during a stalled read, profile reuse and no replay on 307 or 421. |
| `make -f tests/wss_browser/Makefile trace` | nginx and websocketd verify HTTPS and WSS credential sharing, HSTS, cookie omission, rejected upgrades, sibling origin isolation, subprotocol and compression negotiation and twenty closed TCP connections. |
| `make -f tests/wss/Makefile` | websocketd over TLS checks echo, cancellation, trust isolation and close. |
| `make -f tests/cors/Makefile fetch` | [Offline Fetch checks](../tests/cors/fetch/) compare selected WPT assertions and 1,024 Chromium field decisions in native and Psi tests. |
| `make -f tests/cors/Makefile trace` | nginx logs preflights, exact pinned and system requests, withheld source cookies and a destination-selected cookie. Compare the method logs, including [reused preflights](../tests/cors/permits.txt), [binary uploads](../tests/cors/put.txt) and all 189 socket closes. |
| `make -f tests/strict/Makefile` | nginx and process-local libnss-wrapper check HSTS upgrades on redirects and subdomains, TLS trust isolation, expiry, cache behavior and rejected redirect and 304 metadata. |
| `make -f tests/hsts/Makefile` | curl and Omega learn from the same TLS response and upgrade a child domain. |
| `make -f tests/websocket/Makefile` | websocketd independently checks the upgrade, fragmented echo, ping and shutdown. |
| `make -f tools/capture/Makefile check` | libpcap selects synthetic packets. Includes live-pipe rotation, replay, short input, output failure and invalid arguments. |
| `make -f tools/segments/Makefile compare` | TShark and mergecap check timestamp order, per-interface metadata and payload bytes across PCAP and PCAPNG. |
| `make inspect && make -f tests/differential/Makefile` | [TShark, editcap, text2pcap and jq](../tests/differential/) compare fields, trees, timestamps, filters, stream bytes, application units and protocol hierarchies. |

## Additional fixtures

These targets require extra native packages, disk or guest assets.
Use trusted dependencies and keep the test peers isolated.

### Resolvers and browser transports

- [DNSSEC](../hosted/dnssec/) uses libunbound8, ldnsutils, Unbound,
  GLib and OpenSSL 3. Run `make -f tests/dnssec/Makefile trace` with
  strace to check 29 socket lifetimes including validation failures.
- [Validated HTTPS](../hosted/validated_https/) also needs nginx. Run
  `make -f tests/validated_https/Makefile trace quic-trace` to check 92
  TCP socket lifetimes and another 52 resolver and QUIC sockets. Check
  [pool expiry](../hosted/validated_navigation/) during a callback, a
  short CNAME lifetime and refusal of a mixed valid and bogus address set.
- [HTTP/3 browser navigation](../tests/http3_browser/) uses nginx QUIC.
  Run `make -f tests/http3_browser/Makefile trace` to check 71 UDP
  bindings and matching closes with each stream limit. A [slow response](../tests/http3_browser/deadlines.omg)
  expires independently while the next stream completes. The 66 count
  includes the [decoded transfer](../tests/http3_browser/transfer.omg)
  cases added after the portable baseline. That baseline checks 55.
  Use `streams` with a debug build of nginx for independent connection
  and stream IDs on the page and its eight discovered resources, and
  on [ordered navigations](../tests/http3_browser/ordered.omg) including GOAWAY.
  gzip, brotli, zstd and pigz supply compressed and malformed representations.
  Run `make -f tests/cors/Makefile quic` separately for preflight,
  reuse, binary PUT, sharing before decoding and 105 matching UDP binds and closes.
- [HTTP/3](../hosted/http3/) uses a pinned quiche build and independent
  ngtcp2 server. `make -f tests/http3/Makefile` includes a 100% loss path,
  expired certificates, concurrent streams on IPv4 and IPv6, independent
  stream cancellation, deferred uploads, zero stream or insufficient
  header credit, [source migration](../tests/http3/handoff/) and explicit same-host Alt-Svc grants.
- [STUN](../clients/stun/) uses coturn with authenticated services disabled,
  bound only to the two loopback addresses. Run `make -f tests/stun/Makefile`.
- [DNS over QUIC](../hosted/doq/) exercises both address families against
  Knot. Use `make -f tests/doq/Makefile trace` to check socket cleanup,
  destination confinement and the absence of TCP fallback.
- [DNS over TLS](../hosted/dot/) exercises IPv4 and IPv6 with Unbound
  and OpenSSL. Use `make -f tests/dot/Makefile trace` with strace for
  the TCP closure counts and absence of datagram sockets.
- [Pure-Omega encrypted DNS (DoT, DoH & DoQ)](../hosted/native_dns/) uses
  `dnsmasq`, `nginx`, OpenSSL 3, and `aioquic` with zero OpenSSL, `libsoup`,
  `libquiche`, or `libc` linked into the client (`ldd` == `not a dynamic
  executable`). Run `make -f tests/native_dns/Makefile trace` to verify 33 live
  cases across IPv4/IPv6 DoT, HTTP/1.1 & HTTP/2 `POST`/`GET ?dns=` DoH, and
  RFC 9250 DoQ over 2-cert ECDSA P-256, ECDSA P-384, and RSA-2048 chains plus
  28/28 cleanly closed TCP/UDP sockets under `ulimit -s 3072`.
- [Pure-Omega authoritative DNS server (UDP, TCP, DoT, DoH & DoQ)](../hosted/native_dns_server/)
  serves one shared `clients/dns/server.omg::Zone` with zero OpenSSL, `libsoup`,
  `libquiche`, or `libc` on either server or client (`ldd` == `not a dynamic
  executable`). Run `make -f tests/native_dns_server/Makefile check` to verify 54
  live cases across UDP4/6 (`A`/`AAAA`/`TXT`/case-insensitive/`NODATA`/`NXDOMAIN`/
  `FORMERR`/`NOTIMP`/short-packet refusal), pipelined TCP, DoT TLS 1.3 (`ALPN dot`),
  DoH HTTP/1.1 & HTTP/2 (`POST`/`GET ?dns=` + `415`/`404`/`400`/`405`), and DoQ
  QUIC v1 (`ALPN doq`, 3 persistent streams + garbage 1-RTT resilience + non-zero QID
  `DOQ_PROTOCOL_ERROR (0x2)` close) against both external `curl`/Python `ssl`/`aioquic`
  and pure-Omega static `hosted/native_dns` over ECDSA P-256 IPv4/IPv6 & ECDSA P-384
  under `ulimit -s 3072`.
- [Pure-Omega proxy tunneling (SOCKS5, HTTP CONNECT & nested TLS 1.3-in-TLS 1.3 HTTPS CONNECT)](../hosted/native_proxy/)
  uses live `nginx` TLS 1.3 HTTP/1.1 + HTTP/2 (2-cert ECDSA P-384 origin) and 5
  independent local proxy listeners (including a 2-cert ECDSA P-256 TLS 1.3 HTTPS
  CONNECT proxy) with zero OpenSSL, `libsoup`, or `libc` linked into the binary
  (`ldd` == `not a dynamic executable`). Run `make -f tests/native_proxy/Makefile trace`
  to verify 18 live cases (SOCKS5 `NO_AUTH`/`USERPASS` across IPv4/Domain/IPv6,
  plaintext anonymous & Basic `CONNECT`, true nested TLS 1.3-in-TLS 1.3 HTTPS
  `CONNECT` over HTTP/1.1 & HTTP/2 `ALPN h2`, `407`/`403`/CA/grant refusals)
  plus 17/17 cleanly closed sockets under `ulimit -s 3072`.
- [Routed HTTPS](../hosted/routed_https/) requires the Linux poll and
  clock compiler fixes. Stock Omega b74e4359 passed with Unbound, nginx,
  OpenSSL and IPv6 loopback.
  Run `make -f tests/routed_https/Makefile trace` with strace to check
  141 socket lifetimes including [browser navigation](../hosted/routed_browser/), 87 DNS questions, [service grants](../tests/routed_https/discovery.omg),
  TLS identities, HTTP framing and
  incremental [record delivery](../tests/routed_https/streaming.omg).
- [Pinned browser pools](../tests/pinned_pool/) use nginx on IPv4 and
  IPv6. Run `make -f tests/pinned_pool/Makefile trace` to check the
  exact 33 connections and matching closes, including TLS failures,
  [page revalidation](../tests/pinned_pool/cache.omg), route and
  credential changes, refusal of a relabelled body and [navigation across
  granted origins](../tests/pinned_pool/changes.omg).
- [Dual-stack racing](../hosted/racing/) uses nginx on IPv4 and IPv6. Run
  `make -f tests/racing/Makefile trace` with strace to count connects and closes.
- [WebSocket origin identity](../hosted/wss/) uses five websocketd
  servers. `make -f tests/wss/Makefile trace` checks numeric peers,
  connection counts, certificate failures and close accounting. Run
  `make -f tests/native_wss/Makefile trace` for 100% static pure-Omega
  [native WSS over TLS 1.3](../hosted/native_wss/) (zero `libsoup-3.0`, zero
  OpenSSL, zero `libc`, 4/4 Native+Psi on pure [clients/websocket](../clients/websocket/),
  27 live TLS 1.3 `wsproto` cases across IPv4/IPv6, 2-cert ECDSA P-256/P-384 &
  RSA-2048 chains, all three AEAD suites, fragmented UTF-8 + interleaved
  `PING`/`PONG`, subprotocol negotiation, refusals, and 23/23 cleanly closed
  sockets under `ulimit -s 3072`), or `make -f tests/native_wss2/Makefile trace`
  for 100% static pure-Omega [native WSS over HTTP/2](../hosted/native_wss2/)
  (RFC 8441 Extended CONNECT over ALPN `h2`, zero OpenSSL/`libsoup`/`libc`,
  20 live Node.js `nghttp2` + `ws` cases across multiplexed streams, fragmented
  UTF-8 + interleaved `PING`/`PONG`, subprotocol negotiation, 2-cert ECDSA
  P-256/P-384 & RSA-2048 chains, IPv4 & IPv6, all refusal paths, and 17/17
  cleanly closed sockets under `ulimit -s 3072`).
- Run `make -f tests/native_server/Makefile trace` for 100% static pure-Omega
  [native TLS 1.3 multi-protocol server](../hosted/native_server/) (zero OpenSSL,
  zero `libsoup`, zero `libc`, serving HTTPS/1.1 keep-alive/SSE, HTTP/2 + gRPC
  trailers via RFC 7301 ALPN `h2`/`http/1.1`, and RFC 6455 WebSocket `101`
  upgrade with mandatory client masking across ECDSA P-256 & P-384, IPv4 & IPv6,
  verified live against `curl --tlsv1.3 --http1.1/--http2`, `openssl s_client -tls1_3`,
  Python `wsproto`, and pure-Omega `native_https`/`native_wss` clients with 3
  adversarial refusals and 18/18 listener+accepted sockets cleanly closed under
  `ulimit -s 3072`).
- Run `make -f tests/native_http3_server/Makefile check` for 100% static pure-Omega
  [native HTTP/3 over QUIC v1 server](../hosted/native_http3_server/) (zero `libquiche`,
  zero OpenSSL, zero `libc`, `ldd` == `not a dynamic executable` on both server and
  client fixtures, serving persistent multi-stream HTTP/3, 2 KiB POST, 6 KiB streaming,
  and gRPC `grpc-status: 0` trailers across ECDSA P-256 IPv4/IPv6 and ECDSA P-384,
  verified live under `ulimit -s 3072` against both external `aioquic` with adversarial
  short Initial & garbage 1-RTT refusals and pure-Omega `hosted/native_http3` with
  untrusted CA `TLS_FAILED` refusal).
- [MQTT](../clients/mqtt/) uses a local Mosquitto broker and an
  independent subscriber. Run `make -f tests/mqtt_tls/Makefile trace` for
  [OpenSSL TLS](../hosted/mqtt/) on IPv4 and IPv6 and 15 socket lifetimes, or
  `make -f tests/native_mqtt/Makefile trace` for 100% static pure-Omega
  [native MQTT over TLS 1.3](../hosted/native_mqtt/) (zero OpenSSL, zero
  `libc`, IPv4 + IPv6, 2-cert ECDSA P-256/P-384 & RSA-2048 chains, all three
  TLS 1.3 AEAD suites, MQTT 3.1.1 & 5.0, and 22/22 cleanly closed sockets under
  `ulimit -s 3072`). The [inspector](../tools/inspect/) compares
  all 14 control packet types in a separate loopback capture.
- [TURN](../clients/turn/) uses the classic authenticated UDP
  profile with coturn. Test all four IPv4 and IPv6 control and relay
  combinations and [replay 48 TShark observations](../tests/turn/). Run `make -f tests/turn/Makefile` on Linux with
  unshare and iproute2. Its isolated namespace has only loopback.
  Check [authenticated STUN](../clients/stun_auth/) and [ICE Lite](../clients/ice_lite/)
  separately with `make -f tests/stun_auth/Makefile` and `make -f tests/ice/Makefile`.
### Captures and large transfers

- [Routed datagrams](../tests/differential/routed/) use
  `make -f tests/differential/Makefile compare-routed`. Two Linux
  interfaces observed 16 packets each. After three removals, all 13
  remaining matches agree with a TShark join by UDP ports and payload.
  Use [exact alignment](../tools/inspect/guides/captures.md#compare-across-missing-packets)
  when comparing byte-identical frames.
- [HTTP diagnostics](../tools/inspect/guides/web.md#locate-failed-messages)
  distinguish TCP gaps, HTTP framing, HPACK and per-stream resets.
  The [fixture checks](../tests/differential/web-expert.mk) include
  cancellation on stream 1 at packet 26 with request packet 14.
- [TURN control and relay](../tests/turn/) use
  `make -f tests/differential/Makefile turn-events`. TShark checks
  request numbers and elapsed times for 28 replies in the 80-packet
  coturn recording. Separate assertions check 16 links to channel binds.
- [Live capture](../tests/guest/) runs in a QEMU Linux guest with no NIC.
  The recorded run rotated ten TCP packets across five files with zero reported drops.
  The inspector and TShark recovered the same eleven bytes each way.
  This exercise does not require host packet-capture privileges.
- [High-cardinality comparison](../tests/benchmarks/capture/#high-cardinality-conversations)
  uses `make -f tests/benchmarks/capture/Makefile million-flows million-endpoints`.
  Compare each stream ID and reverse port on 1,048,576 connections, then
  compare packets and bytes in both directions for 1,048,577 endpoints.
- [Compressed HTTP objects](../tests/differential/encoded.md#large-objects-from-live-peers)
  require a separate inspector build. Run the documented prerequisites
  followed by `make -f tests/differential/large-coded.mk live` on private loopback.
- [Large-stream comparison](../tests/benchmarks/capture/) checks offsets above
  4 GiB, timestamps and reader peak memory. Run
  `make -f tests/benchmarks/capture/Makefile compare` with GNU time.
- [Indexed headless session throughput & persistent index reload](../tests/benchmarks/capture/Makefile)
  uses `make -f tests/benchmarks/capture/Makefile session-bench` under `ulimit -s 3072`
  to benchmark both 1,048,704-packet and >4 GiB (65,537 x 64 KiB) seekable captures
  across cold `--session --index-file` builds, warm `OMGIDX01` reloads, O(1) random
  access past 4 GiB offsets, De Morgan bitmask-skipped queries, and peak RSS.
- [Large TCP and application replay](../tests/benchmarks/capture/) uses
  `make -f tests/benchmarks/capture/Makefile long-stream long-http replay`.
  Compare raw bytes, HTTP messages and TLS records. For interleaved
  HTTP/2 streams use `make -f tests/differential/Makefile http2-objects`.
- [Streaming TLS](../tests/benchmarks/capture/) uses
  `make -f tests/benchmarks/capture/Makefile records` to compare 1,024 records
  with TShark and `large-records` to check the final event beyond 4 GiB.
- [Small packets](../tests/benchmarks/capture/) use `make -f tests/benchmarks/capture/Makefile mixed`
  with mergecap, TShark and GNU time. See the benchmark for session resets
  and the default-settings timeout on artificial repetition.
- [Multi-file replay](../tools/segments/) uses `make -f tests/benchmarks/capture/Makefile series`
  with mergecap and GNU time. The `ordered` target adds TShark and checks a
  three-way tie across 98,304 packets. The delayed pipe experiment uses
  `make -f tools/capture/Makefile pressure` on Linux.
### Linux peers and Cathedral guests

- [Linux routed HTTP](../tests/tcp_linux/) requires a disposable network
  namespace with TAP. Run the static example, then use `ASSIGN=1` with
  dnsmasq for live DHCP and IPv6 autoconfiguration. Separate exercises
  cover [renewal](../tests/tcp_linux/leases.md), [admission and timeouts](../tests/tcp_linux/listener.md)
  and [three simultaneous streams](../tests/tcp_linux/bulk.md).
- [Historical Cathedral](../tests/cathedral_guest/) records exact checkouts,
  an isolated lab patch, the QEMU exchange and a 12-frame replay. No
  current Cathedral image is implied by a passing replay. The [HTTP lab](../tests/cathedral_http/)
  checks retransmission, payload and FIN exchange on the same historical pair.
  [Mixed-revision guest](../tests/cathedral_guest/userspace.md) exercises
  the newer application with compatibility edits on the older kernel.
- [Current-kernel Cathedral](../examples/cathedral/) runs the application
  against pinned platform packages without modifying Cathedral. CI checks
  the direct and staged consumers and the broker tests, then replays the
  three captures. Run the opt-in smoke target for live isolated boots.
  The [optional Chromatic guest](../examples/chromatic/) resolves links
  from a document served by nginx and computes a CSS color. TShark and
  the inspector check every resulting connection and response.
  The [shared provider](../examples/sharing/) checks backpressure,
  cancellation and reader disconnects across two independently authorized
  applications.
- [Windowed TCP](../stack/endpoints/tcp_window/interop.md) describes the
  independent smoltcp exchange. The committed tests replay its segments.
- [High-BDP userspace TCP against live Linux](../tests/tcp_high_bdp/) runs
  `make -f tests/tcp_high_bdp/Makefile check` in CI (`verify (peers)`) over an
  isolated `veth` pair (`AF_PACKET` `SOCK_RAW`, no `/dev/net/tun` required),
  driving `ScalableEndpoint` across 16 MiB CUBIC/BBR/NewReno uploads (1 MiB
  and 256 KiB rings), 16 MiB downloads, live 3-drop RFC 6675 SACK upload and
  download loss recovery, live passive High-BDP server (2 MiB bidirectional,
  `wscale=5`, `SACK`, `SYN-ACK+ECE`, `ECT(0)`), and live stateless RFC 4987
  SYN-cookie flood defense (64 spoofed SYNs + 16 forged ACKs absorbed with 0
  slots allocated before serving a real Linux client 1 MiB bidirectional)
  under `ulimit -s 6144` with TShark verification of IPv4/TCP checksums,
  `wscale=5`, `window > 65535`, `ECT(0)`, wire SACK blocks, and all 65
  stateless SYN-ACKs.
- [Userspace TCP + TLS 1.3 + HTTP/1.1 & HTTP/2](../tests/stack_https/) runs
  `make -f tests/stack_https/Makefile check` to verify 5/5 Native+Psi
  `reaches none` tests (2,900B POST across 6 TCP segments with mid-record
  segment drop, single-RTT RFC 6675 SACK repair, ECN `CE -> ECE -> CWR`,
  TLS 1.3 `KeyUpdate`, HTTP/2 over `ALPN h2`, and MITM tamper/CA/UTC/SAN
  refusals) and links `stack_https_guest` as a 100% static zero-libc ELF
  with `0x000000` bytes of `.data`/`.bss` (`readelf -lW` `RW` == 0) under
  `ulimit -s 3072`.
### Chromatic navigation

The [hosted consumer check](../tests/chromatic/) compiles a fixed browser
revision against the candidate Network and executes its startup policy,
HTTP/3 WebSocket, EventSource and first-transport tests in isolation. The
guest check has a separate revision. The consumer release profiles below
verify the other direction with the dependencies declared in Chromatic.

- [Chromatic](https://github.com/CathedralOS/Chromatic/pull/116) pins the
  compiler, Network and Cryptography separately. Its `python3 tools/verify.py hosted`
  builds both modes and checks actual PNG equality, named fixtures,
  same-origin redirects, integrity metadata and stylesheet cascade order
  under reverse response delivery from a Python h2 peer. [The HTTP/3 profile](https://github.com/CathedralOS/Chromatic/pull/123)
  adds `python3 tools/verify.py quic` and checks IPv4 and IPv6 with ngtcp2.
  Later checks exercise [DNSSEC](https://github.com/CathedralOS/Chromatic/pull/160),
  [streamed events](https://github.com/CathedralOS/Chromatic/pull/170),
  [profile sockets](https://github.com/CathedralOS/Chromatic/pull/176),
  [ordered HTTPS and CONNECT](https://github.com/CathedralOS/Chromatic/pull/188)
  and [CORS](https://github.com/CathedralOS/Chromatic/pull/190). Use the pins
  and verification commands in the relevant consumer revision. Its
  optional profiles also include `dnssec` and `quic-dnssec`.
- [Private HTTP/3 caching](https://github.com/CathedralOS/Chromatic/pull/315),
  [encoding variants](https://github.com/CathedralOS/Chromatic/pull/324)
  and [transport media types](https://github.com/CathedralOS/Chromatic/pull/329)
  add consumer checks for peer requests on cache hits, revalidation and
  UTF-8 admission of documents and linked stylesheets.

Record test versions and raw results before updating a comparison. Keep
captures and decoded fields private unless their contents are explicitly
safe to publish. [Open release work](frontier.md) is tracked by workflow.
