# Network

Use Network to fetch a resource, drive a protocol over a link or
investigate a recording. The wire and analysis packages are pure Omega.
Hosted adapters make access to sockets, clocks, trust stores and native
libraries explicit. A DNS client and an offline packet inspector share a
decoder. Neither depends on the other.

| Start with a task | Entry | Example |
| --- | --- | --- |
| Fetch a page (browser policy) | [Browser session](hosted/navigation/) | [Concurrent resources](tests/resources/main.omg) |
| Call HTTPS with zero OpenSSL and zero `libsoup` | [Native HTTPS](hosted/native_https/) | [Static ELF + live nginx check](tests/native_https/) |
| Call HTTP/3 with zero `libquiche` and zero OpenSSL | [Native HTTP/3](hosted/native_http3/) | [Static ELF + live aioquic check](tests/native_http3/) |
| Call HTTPS without `libsoup` (OpenSSL 3 TLS) | [Unified HTTPS](hosted/unified/) | [Live nginx + `ldd` check](tests/native_https/) |
| Run pure-Omega TLS 1.3 | [Native TLS 1.3](clients/tls13/) | [Static ELF OpenSSL 3 interop](tests/native_tls13/) |
| Resolve a name | [DNS client and server](clients/dns/) | [Local exchange](examples/loopback/lookup.omg) |
| Inspect or stream a recording | [Offline & live inspector](tools/inspect/) | [Reference comparisons](tests/differential/) |
| Collect or merge traffic | [Capture](tools/capture/) and [segments](tools/segments/) | [Disconnected guest](tests/guest/) |
| Serialize a public result | [Case and field IDs](tests/schema/) | [Protobuf comparison](tests/schema/report.proto) |
| Drive a network link | [Scalable sockets, TCP & QUIC](stack/) | [Linux peer](tests/tcp_linux/sockets.md) and [Cathedral guest](examples/cathedral/) |

[Follow a request or a packet](docs/architecture.md) from the first
decision to its test. See [coverage and open work](docs/frontier.md)
before choosing a protocol profile, and
[formal proofs and boundaries](docs/proof-boundaries.md) for the
machine-checked invariants in pure Omega packages.

## Try it

Use a Linux x86-64 host with GNU Make, timeout and the release Omega compiler.
The development baseline is [Omega 3e610ba3](https://github.com/CathedralOS/Omega/commit/3e610ba333f38ba8b72f3bdb4302e2317d2d16d4).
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

Select a package from the [workspace](build.omg) by its declared name.
Run `make packages` to list names and paths. For example, the DNS wire
codec, active resolver and passive analyzer are separate dependencies.
See the [consumer test](tests/packages/) for a complete exchange and
a pinned Git build with no sibling checkout.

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
independent [TCP endpoint](stack/endpoints/tcp/) targets controlled simulations.

## Package map

When adding code, choose the owner by what the caller needs.

| Responsibility | Start here | Next step |
| --- | --- | --- |
| Read or write bytes | [Internet primitives](core/internet/) | [Wire formats](protocols/) and [capture formats](analysis/capture/) |
| Explain observed traffic | [Packet evidence](analysis/packet/) | [Queries](analysis/query/) and the [offline inspector](tools/inspect/) |
| Act on a packet or timeout | [IP path](stack/) | [Endpoint state](stack/endpoints/) and [client policy](clients/) |
| Access a host or provider | [Hosted sessions](hosted/) | [Platform integrations](integrations/) and [examples](examples/) |

For example, add DNS wire fields in [the DNS codec](protocols/dns/).
The [resolver](clients/dns/) decides what to do with an answer. The
[packet inspector](analysis/packet/decode/applications.omg) records what was
present, including partial answers. Test the shared decoder with local bytes
and the two consumers independently. See [verification](docs/verification.md)
for fixtures, simulations and interoperability checks.

See the [protocol and package index](docs/packages.md) for individual
codecs, clients and tools. When updating a sibling checkout, check
[which local dependency paths moved](docs/architecture.md#moving-a-local-checkout).

## Verification

| Command | What runs |
| --- | --- |
| `make -j2 test` | Native and Psi comparisons for the standalone packages. Per-package counts are printed. Logs are under `build/check`. |
| `make loopback` | Real local UDP and TCP exchanges with bounded waits. |
| `make inspect` | Offline CLI, byte-for-byte projection and predicate checks. |
| `make integration` | Cathedral Frame compatibility and deterministic replay including a dropped response. Requires a sibling [Cathedral](https://github.com/CathedralOS/Cathedral/tree/6fc011b44ab36de69e11712d486684b43dc1a948) checkout. |
| `make bench` | [Native microbenchmark](tests/benchmarks/packet/) with validated results. |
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
