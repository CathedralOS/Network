# Network

Use Network to fetch a resource, drive a protocol over a link or
investigate a recording. The wire and analysis packages are pure Omega.
Hosted adapters make access to sockets, clocks, trust stores and native
libraries explicit. A DNS client and an offline packet inspector share a
decoder. Neither depends on the other.

| Start here | Working example |
| --- | --- |
| Require local DNSSEC validation | [Signed address lookup](hosted/dnssec/) and [HTTPS over a validated address](hosted/validated_https/) |
| Resolve over a trusted numeric peer | [DNS over TLS](hosted/dot/) and [DNS over HTTPS](hosted/doh/) |
| Restrict actual HTTPS destination addresses | [Routed HTTPS](hosted/routed_https/) and [DNS-to-origin example](tests/routed_https/main.omg) |
| Pool ordered same-origin navigations | [Ordered pages](hosted/navigation/#ordered-pages) and [reuse example](tests/pool/main.omg) |
| Fetch same-origin stylesheets with independent limits | [Resource groups](hosted/navigation/#independent-same-origin-resources) and [HTTP/2 example](tests/resources/main.omg) |
| Fetch a URL with cookies, redirects and conditional requests | [Private HTTPS session](hosted/navigation/) and [test application](tests/navigation/main.omg) |
| Share a session across concurrent GETs | [HTTP/1.1 and HTTP/2](hosted/http/) with deadlines and cancellation |
| Fetch over QUIC with a chosen IPv4 peer | [HTTP/3](hosted/http3/) using quiche and TLS 1.3 |
| Analyze a capture from a terminal or agent | [inspect](tools/inspect/) for filtering, projection, trees and streams |
| Collect traffic from an authorized local peer | [capture](tools/capture/) and [disconnected guest](tests/guest/) |
| Rotate, replay or merge recordings | [segments](tools/segments/) for live PCAP rotation, ordered replay and multi-interface timestamp merge |
| Share a link across concurrent applications | [Standalone sockets](stack/sockets/) and [mixed Linux peer example](tests/tcp_linux/sockets.md) |
| Implement a packet provider | [Standalone UDP and TCP](stack/transport/), [Cathedral Frames](integrations/cathedral/) and [windowed TCP](endpoints/tcp_window/) |
| Run Network inside Cathedral | [Two-task guest client](examples/cathedral/) with DHCP, DNS, TCP recovery and an optional [Chromatic URL entry](examples/chromatic/) |

## Try it

Use a Linux x86-64 host with GNU Make, timeout and the release Omega compiler.
The development baseline is [Omega b74e4359](https://github.com/CathedralOS/Omega/commit/b74e4359739bf9552b03f121240c735c51a1c224).
With sibling checkouts, from the Network root

```sh
export PATH="$PWD/../Omega/target/release:$PATH"
export OMEGA_LIBRARY_ROOT="$PWD/../Omega/source/library"
make loopback
make inspect
build/inspect/inspect --fields
build/inspect/inspect tests/replay/dns.pcap dns.answer.ttl --where udp.src_port=53
build/inspect/inspect tests/replay/dns.pcap --conversations
build/inspect/inspect tests/differential/mixed.pcap --stats
build/inspect/inspect tools/inspect/fixtures/application.pcap --follow 1 --http
build/inspect/inspect tools/inspect/fixtures/tcp.pcap --follow 1
build/inspect/inspect tests/replay/dns.pcap --tree --where 'dns.answer.ttl >= 300'
build/inspect/inspect tests/differential/mixed.pcap --tsv vlan.tci,tcp.seq --where 'ipv6.src=2001:db8::/32 && (tcp.seq || udp.src_port > 1024)'
```

The loopback examples exchange DNS over UDP and HTTP/1.1 over TCP using
ephemeral localhost ports. The inspector reads [a synthetic capture](tests/replay/dns.pcap).
The response is packet 2. Its TTL is 300 seconds, encoded in four bytes at
frame offset 78 and file offset 206. Remove the field and predicate to see
the whole exchange. No daemon, public DNS resolver or capture privileges are
needed.

## Build an application

Git consumers can select the pure `network_http` package by name from
the root workspace. Pin a commit containing the workspace declaration
and use `PackageSelection::Named { package: "network_http" }` with
`Source::Git`. See [HTTP message framing](protocols/http/) for incremental
reading and fixed-length response writing.

For a sibling project, add this dependency inside its Omega build machine
after importing `{omega}/build/dependency.omg`.

```omega
_ = |dependency|::add(builder, |dependency|::from_source(Source::Path { location: "../Network/protocols/dns" }));
```

Import the wire module in the application. This creates a question without
using any host services. The caller supplies the ID and owns the bytes.

```omega
use {network_dns}/wire.omg as dns;

public machine question(out: @mutable [u8], id: u16) -> u64 {
    |dns|::query(out, "example.test", id, |dns|::A)
}
```

A zero length means no packet should be sent. For the complete transaction
see [the client](clients/dns/) and [the local exchange](examples/loopback/lookup.omg).
The [HTTP example](examples/http/) shows how to feed a parser from arbitrary
socket read boundaries. Ordinary applications use Omega's host sockets. The
independent [TCP endpoint](endpoints/tcp/) targets controlled simulations.

## Package map

When adding code, choose the owner by what the caller needs.

| Responsibility | Start here | Next step |
| --- | --- | --- |
| Read or write bytes | [Internet primitives](core/internet/) | [Wire formats](protocols/) and [capture formats](capture/) |
| Explain observed traffic | [Packet evidence](analysis/packet/) | [Queries](analysis/query/) and the [offline inspector](tools/inspect/) |
| Act on a packet or timeout | [IP path](stack/) | [Endpoint state](endpoints/) and [client policy](clients/) |
| Access a host or provider | [Hosted sessions](hosted/) | [Adapters](adapters/), [integrations](integrations/) and [examples](examples/) |

For example, add DNS wire fields in [the DNS codec](protocols/dns/).
The [resolver](clients/dns/) decides what to do with an answer. The
[packet inspector](analysis/packet/decode/applications.omg) records what was
present, including partial answers. Test the shared decoder with local bytes
and the two consumers independently. See [verification](docs/verification.md)
for fixtures, simulations and interoperability checks.

### Packages by task

| Task | Packages |
| --- | --- |
| Read and write frames | [Ethernet and VLAN](protocols/ethernet/), [ARP](protocols/arp/), [IPv4](protocols/ipv4/), [IPv6](protocols/ipv6/), [ICMP](protocols/icmp/) |
| Check transport bytes | [Internet helpers](core/internet/), [UDP](protocols/udp/), [TCP, options and sequence arithmetic](protocols/tcp/) |
| Exchange messages | [DNS](protocols/dns/), [DHCPv4](protocols/dhcp/), [HTTP/1.1](protocols/http/), [WebSocket](protocols/websocket/), [MQTT 3.1.1](protocols/mqtt/), [TLS record framing](protocols/tls/) |
| Drive clients | [DNS transactions](clients/dns/), [DHCP leases](clients/dhcp/), [host datagrams](adapters/omega/), [staggered dual-stack dial](hosted/racing/) |
| Prepare a browser request | [URL](protocols/url/), [IDNA](hosted/idna/), [PSL](hosted/psl/), [HSTS](hosted/hsts/), [Alt-Svc](clients/alt_svc/), [cookies](clients/cookies/), [private cache](clients/cache/), [CORS](hosted/cors/) |
| Establish a session | [MQTT](clients/mqtt/), [WebSocket opening](clients/websocket/), [secure WebSocket client](hosted/wss/), [browser WebSocket upgrades](hosted/wss_browser/), [STUN Binding](clients/stun/), [authenticated Binding](clients/stun_auth/), [ICE Lite](clients/ice_lite/), [TURN relay](clients/turn/), [authoritative DNS exercise](examples/resolver/) |
| Manage an IP path | [Address admission](stack/configuration/), [Reassembly](stack/reassembly/), [neighbors](stack/neighbor/), [routes](stack/routing/), [path MTU](stack/pmtu/), [transport](stack/transport/), [socket service](stack/sockets/) |
| Read and write captures | [PCAP](capture/pcap/), [PCAPNG](capture/pcapng/) |
| Find evidence | [Statistics](analysis/statistics/), [Packet fields](analysis/packet/), [predicates](analysis/query/), [JSON Lines CLI](tools/inspect/) |
| Add a UDP decoder | [Versioned observation contract](analysis/dissector/), [NTPv4 wire reader](protocols/ntp/), [NTP packet evidence](analysis/ntp/), [STUN evidence](analysis/stun/) |
| Reconstruct conversations | [Bidirectional accounting and TCP follow](analysis/conversations/), [TCP byte provenance](analysis/tcp/), [DNS correlation](analysis/dns/), [HTTP stream evidence](analysis/http/), [HTTP, WebSocket and TLS over TCP](analysis/streams/) |
| Simulate or integrate | [Link scheduling](simulation/link/), [multi-link simulation](simulation/topology/), [socket lab](examples/simulation/), [TCP endpoint](endpoints/tcp/), [Cathedral provider](integrations/cathedral/), [guest DNS and HTTP](tests/cathedral_stack/), [end-to-end replay](tests/replay/) |

## Verification

| Command | What runs |
| --- | --- |
| `make -j2 test` | Native and Psi comparisons for the standalone packages. Per-package counts are printed. Logs are under `build/check`. |
| `make loopback` | Real local UDP and TCP exchanges with bounded waits. |
| `make inspect` | Offline CLI, byte-for-byte projection and predicate checks. |
| `make integration` | Cathedral Frame compatibility and deterministic replay including a dropped response. Requires a sibling [Cathedral](https://github.com/CathedralOS/Cathedral/tree/65172782ec4fe021eda8d824b36bb743a72b5d00) checkout. |
| `make bench` | [Native microbenchmark](benchmarks/packet/) with validated results. |
| `make -j2 verify` | Formatting, test, loopback, integration and benchmark targets. |
| `make source-check` | Omega source verification of package, integration, loopback and benchmark roots. |
| `make -f tests/peers/Makefile` | Hosted local peers, offline libpcap and TShark comparisons. See [requirements](docs/verification.md). |

## Scope

Each package documents the profiles and limits a caller needs to handle.
The [evidence matrix](docs/frontier.md) distinguishes the tested workflows
from open release work. The [comparison guide](tests/differential/) maps
the inspector to TShark on specific fixtures. Neither a matching field nor
a passing fixture establishes complete protocol support.

See [architecture](docs/architecture.md), [encrypted transport
boundaries](docs/encrypted-transports.md) and [verification](docs/verification.md).
