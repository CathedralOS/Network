# Development verification

Run from the repository root with Omega on PATH and OMEGA_LIBRARY_ROOT
pointing to the matching source/library directory. The integration tests
import Cathedral from the sibling checkout. The standalone packages and
example applications need only Omega.

```sh
make -j2 verify
make source-check
```

The reference run used Linux x86-64, Rust 1.100.1, release Omega f0013bcf
and Cathedral a7e77ec6. It exercised 136 test cases from 27 roots on native
and Psi. Every pair agreed. Each test invocation writes its own results.log
under build/check. A failed runner or a target without a compared test fails
the build. Additional behaviors exercised outside the package tests include

- UDP DNS exchange on ephemeral loopback sockets, including poll timeout and oversized datagram recovery.
- TCP HTTP/1.1 local exchange including partial reads and a chunked response.
- Packet projection and selection compared with [expected JSON lines](../tests/replay/ttl.jsonl).
- Simulated capture production compared byte for byte with the [independently decoded PCAP](../tests/replay/README.md).
- A [native benchmark](../benchmarks/packet/README.md) checking both DNS results and packet evidence.
- A separate consumer importing the DNS wire package with the README snippet and no network, clock or capture dependencies.

Source verification checks the reachable source graphs under the selected
compiler. It does not prove protocol conformance. Interoperability with a
second capture decoder is limited to the recorded DNS example. Testing of
the hosted transport paths is limited to Linux x86-64. No live interface
capture or Internet target is used.

## Remaining integration work

- The [Cathedral adapter](../integrations/cathedral/) runs against the OS Frame type.
  The legacy UDP modules and boot harness still need strict Omega control-flow
  and type migration before a guest cutover can be compared with this adapter.
  Grant issuance, revocation and queue accounting remain OS responsibilities.
- The [endpoint model](../endpoints/tcp/) exercises the two-peer lifecycle
  under controlled loss. Live applications use the OS TCP stack.
- Capture analysis is bounded. Fragmented IP stops at fragment evidence.
  Flow observers require the caller to supply stream identity and direction.
- The TLS reader describes outer framing. See the [provider boundary](encrypted-transports.md)
  before adding authenticated transport.
