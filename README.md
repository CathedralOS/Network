# Network

Network is a set of **pure Omega packages** for building network applications,
modeling protocol endpoints and inspecting captured traffic. A DNS client and
an offline packet inspector use the same DNS decoder. Each can run without
the other. A simulated link can reproduce a lost response without opening
a socket.

## Try it

Use a Linux x86-64 host with GNU Make, timeout and the release Omega compiler.
The development baseline is [Omega f0013bcf](https://github.com/CathedralOS/Omega/commit/f0013bcf0f448dc27469388f2e19a03a9339d98b).
With sibling checkouts, from the Network root

```sh
export PATH="$PWD/../Omega/target/release:$PATH"
export OMEGA_LIBRARY_ROOT="$PWD/../Omega/source/library"
make loopback
make inspect
build/inspect/inspect --fields
build/inspect/inspect tests/replay/dns.pcap dns.answer.ttl --where udp.src_port=53
build/inspect/inspect tests/replay/dns.pcap --conversations
build/inspect/inspect tools/inspect/tcp.pcap --follow 1
```

The loopback examples exchange DNS over UDP and HTTP/1.1 over TCP using
ephemeral localhost ports. The inspector reads [a synthetic capture](tests/replay/dns.pcap).
The response is packet 2. Its TTL is 300 seconds, encoded in four bytes at
frame offset 78 and file offset 206. Remove the field and predicate to see
the whole exchange. No daemon, public DNS resolver or capture privileges are
needed.

## Build an application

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

| Task | Packages |
| --- | --- |
| Read and write frames | [Ethernet and VLAN](protocols/ethernet/), [ARP](protocols/arp/), [IPv4](protocols/ipv4/), [IPv6](protocols/ipv6/), [ICMP](protocols/icmp/) |
| Check transport bytes | [Internet helpers](core/internet/), [UDP](protocols/udp/), [TCP, options and sequence arithmetic](protocols/tcp/) |
| Exchange messages | [DNS](protocols/dns/), [DHCPv4](protocols/dhcp/), [HTTP/1.1](protocols/http/), [WebSocket](protocols/websocket/), [TLS record framing](protocols/tls/) |
| Drive clients | [DNS transactions](clients/dns/), [DHCP leases](clients/dhcp/), [host datagrams](adapters/omega/) |
| Read and write captures | [PCAP](capture/pcap/), [PCAPNG](capture/pcapng/) |
| Find evidence | [Packet fields](analysis/packet/), [predicates](analysis/query/), [JSON Lines CLI](tools/inspect/) |
| Reconstruct conversations | [Bidirectional accounting and TCP follow](analysis/conversations/), [TCP byte provenance](analysis/tcp/), [DNS correlation](analysis/dns/), [HTTP stream evidence](analysis/http/) |
| Simulate or integrate | [Link scheduling](simulation/link/), [TCP endpoint](endpoints/tcp/), [Cathedral provider](integrations/cathedral/), [end-to-end replay](tests/replay/) |

## Verification

| Command | What runs |
| --- | --- |
| `make -j2 test` | Native and Psi comparisons for the standalone packages. Per-package counts are printed. Logs are under `build/check`. |
| `make loopback` | Real local UDP and TCP exchanges with bounded waits. |
| `make inspect` | Offline CLI, byte-for-byte projection and predicate checks. |
| `make integration` | Cathedral Frame compatibility and deterministic replay including a dropped response. Requires a sibling [Cathedral](https://github.com/CathedralOS/Cathedral/tree/a7e77ec6d5c292aa235f546633242f8a88cc4f41) checkout. |
| `make bench` | [Native microbenchmark](benchmarks/packet/) with validated results. |
| `make -j2 verify` | Formatting, test, loopback, integration and benchmark targets. |
| `make source-check` | Additional Omega source verification of all test and application roots including integration. |

## Scope

Each package documents its supported profile. The published standards remain
authoritative. A passing comparison checks behavior on the stated fixtures.
It does not establish full RFC conformance. The inspector streams files
using a 1 MiB record window and exposes selected numeric fields. It can also
group TCP and UDP conversations and follow up to 4096 TCP payload bytes in
each direction. The TCP endpoint uses one outstanding segment, and the
Cathedral adapter uses the OS frame type without changing OS deployment.
Live capture, general IP reassembly, production TCP, certificate handling,
QUIC and HTTP/3 are outside this release.

See [the original design and delivery plan](docs/architecture.md) and
[encrypted transport decisions](docs/encrypted-transports.md).
