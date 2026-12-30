# CathedralOS Network | Proposed architecture

**First release goal** — A userspace program can ask a permitted DNS peer for an address, and a separate offline tool can explain the same exchange from a capture. Both use the same Omega DNS code. Neither needs the other’s dependencies. A test can replay a timeout without sockets or a clock.

Network was empty at review time. This is a proposal for its first packages. Aether is a proposed consumer. The evidence below comes from the existing projects.

This document records the original plan. See the [package map](../README.md#package-map) for current coverage, the [evidence matrix](frontier.md) for remaining work and the [provider contract](encrypted-transports.md) for protected transports.

## 1. Start with three different jobs

| Caller | Receives | Produces | Authority |
| --- | --- | --- | --- |
| Ordinary application | A permitted datagram channel and name | Answer, timeout, refusal or structured error | Only the channel operations it needs |
| Cathedral network provider or emulator | Frames, deadlines, link configuration | Frames to send, delivery requests, next wakeup | Host owns NIC, grants, queues and time |
| Analyzer | Captured bytes and capture metadata | Field occurrences, diagnostics, possible conversations | None for decoding. File or live access belongs to the caller |

A connected UDP socket supplies a datagram payload. It does not supply Ethernet, IP or UDP headers. A TCP socket supplies an ordered byte stream with arbitrary read boundaries. Never invent missing packet headers, retransmissions or timing from either API. Start decoding at the layer the source actually supplies. Allow a caller to use a codec alone.

The strongest first demo pairs a loopback fixture server with an offline, independently authored capture of the same DNS transaction. Compare DNS facts and outcomes. A recording at the socket boundary can verify the application transcript only. Claim packet equivalence only when an actual frame source was recorded.

## 2. What to take from sibling projects

| Evidence at the reviewed revision | Consequence for Network |
| --- | --- |
| [Omega’s portable service](https://github.com/CathedralOS/Omega/blob/f0013bcf0f448dc27469388f2e19a03a9339d98b/source/library/system/network/network.omg) owns handles and distinguishes resolution, contact, serving, sending and receiving. Sending to a new datagram peer needs both contact and send. | Use its service in a thin hosted adapter. Do not duplicate POSIX, Winsock or cross-platform socket ownership. A raw capture permission is a separate design decision. |
| [Omega’s framed RPC sample](https://github.com/CathedralOS/Omega/tree/f0013bcf0f448dc27469388f2e19a03a9339d98b/samples/programs/systems/framed_rpc_router) separates byte coding, stream processing, routing and fixture traffic. | Drive a conversation from input slices. Test partial reads and multiple messages in one read independently of the transport. |
| [Cathedral’s wire library](https://github.com/CathedralOS/Cathedral/tree/3f243d88215bb68fca5fb5c016dc560007a6b044/source/platform/libraries/network) has Ethernet, ARP, ICMP, UDP over IPv4 and IPv6, DNS, DHCP and checksums. Its UDP code uses fixed frame offsets, known peers and bounded payloads. Its DNS client has a deliberately narrow answer profile. | Treat existing cases as migration fixtures and policy requirements. Split reusable field interpretation from acceptance by the provider. Avoid transplanting these restrictions into universal parsers. |
| [Cathedral’s broker](https://github.com/CathedralOS/Cathedral/tree/3f243d88215bb68fca5fb5c016dc560007a6b044/source/platform/services/network) checks grant ancestry, interface, service and budgets. [Channel contracts](https://github.com/CathedralOS/Cathedral/blob/3f243d88215bb68fca5fb5c016dc560007a6b044/source/platform/contracts/network/channel.omg) cap messages at 1,200 bytes. | Keep identity, revocation, quota enforcement, Matrix IPC and deployment in Cathedral. A 1,200-byte service message, a UDP payload and an Ethernet MTU are different limits. A broker channel is not automatically a raw UDP socket. |
| [Silicon core](https://github.com/CathedralOS/Silicon/tree/1c06dbfeeede5580504646879c172616ad508f33/core) uses bounded state, result types, explicit faults, caller-owned bytes and stable ordering by cycle and insertion sequence. | Copy the contracts. Avoid a dependency on a hardware clock or console-indexed events. Extract common primitives only if another real consumer needs the identical semantics. |
| [OsEmu replay](https://github.com/CathedralOS/OsEmu/tree/5718584dc3f53298f67f735661da52bd1ea9747b/machines/replay) distinguishes a known starting state, scheduled inputs and selected observations. | Keep execution replay distinct from pcap. A capture cannot recover internal deadlines, entropy, grants, send failures or the state before recording. |
| [Fabrica’s counter verifier](https://github.com/CathedralOS/Fabrica/blob/f7590b16fa1e028c522e024ddb45245438326bb8/samples/counter/scenario/verify.omg) checks values before and after each driven edge. [Its CLI](https://github.com/CathedralOS/Fabrica/blob/f7590b16fa1e028c522e024ddb45245438326bb8/source/distribution/cli/trace.omg) consumes separate simulation and trace packages. | Verify each protocol step against expected state and output. Make traces consumable without bringing in a window, agent runtime or presentation model. |

## 3. Organize by protocol, enforce boundaries by package

Suggested first tree. Add a build manifest for each independently imported package. Introduce directories when there is working code for them.

```
core/                     checked spans, endian operations, small status types
protocols/
  dns/                    names, questions, records, encode and decode
    client/               transaction state, peer matching, timeout policy
    observe/              partial exchanges and ambiguous matches
  ethernet/               link header and payload bounds
  ipv4/                   header, fragmentation facts, payload bounds
  udp/                    datagram view, writer, pseudo-header checksum
capture/pcap/             bytes to bounded capture records
analysis/                 layer selection, typed fields, evidence and correlation
adapters/omega/           permitted hosted I/O
tests/                    independent vectors, event schedules, cross-package cases
tools/                    small inspect command and loopback example
```

Keep protocol tests beside the owning package. A DNS application imports DNS and its client. The analyzer selects dissectors at build time. Neither the DNS codec nor the client depends on capture, analysis, a scheduler or the hosted adapter. Dependency checks should reject a pure package reaching network, wall clock, filesystem or console services. Check the dependency closure of a minimal client in CI.

Keep the first shared API small. Use Omega data types, ordinary machines and explicit result cases. Avoid a new description language, runtime plugin registry or universal protocol trait. A datagram, a stream decoder and a request with a deadline are different interfaces. Provide discoverable entry points for each. Promote reusable code after the second protocol demonstrates the same need.

## 4. Specify the contracts before scaling coverage

**Wire.** Read a bounded slice, return checked offsets and lengths into it, and distinguish incomplete input, invalid structure and unsupported features. Never use a claimed wire length to extend the slice. A successful decoder describes exactly which bytes belong to its unit and what remains. An encoder accepts caller-owned output and reports written or required size. Keep the original capture separate from canonical serialization. Padding, unknown options and compressed names can have several equivalent encodings.

**Endpoint.** The caller supplies mutable state, one event, bounded buffers and an output budget. Events include start, datagram received, deadline reached, send completed or refused, and cancellation. Return a typed action or result plus the next deadline. Host code performs I/O and feeds back completion. Specify what happens on would-block and insufficient output capacity so retry never duplicates a committed send. Make stale timer events harmless. The production adapter supplies appropriate IDs and entropy. Tests supply explicit inputs. Avoid hidden retries, DNS resolution or contact with another peer.

**Observer.** Accept direction when known, capture identity, interface, timestamp and precision, captured and original lengths, link type and bytes. Return observations and evidence references. No send path exists. Keep directly decoded fields, inferred relationships and policy judgments distinct. A response without a visible request is an unmatched response. It does not prove that a request was never sent. Keep multiple candidates on ID reuse. Report eviction and uncertainty explicitly.

**Evidence.** Store a stable field ID, typed value, occurrence, source record and byte or bit spans. Derived values can reference several spans across records and a rule ID. Include versioned semantics, units and standards references in a small catalog. Let the inspector request fields on demand. Use the same parsed offsets for the client and the inspector. Never format strings or build a packet tree on the application path. If the caller recycles a frame buffer, retain only bounded owned state or an offset into an independently retained capture.

**Resources.** Bound bytes, work per input, nesting, retained flows, outstanding requests, byte ranges, output events and lifetime. Separate budget exhaustion from protocol invalidity. Return the first omitted range or a dropped-count summary. A capture timestamp can move backward or belong to a different interface clock. Preserve record order and use an explicit replay timeline. Do not globally reorder captures by wall time.

## 5. One worked example

For untagged Ethernet II with a 20-byte IPv4 header, UDP begins at byte 34, the checksum occupies bytes [40,42), and DNS starts at 42. Compute those positions from the actual headers. A VLAN tag or IPv4 options changes them.

| Input | Shared result | Provider policy | Inspector |
| --- | --- | --- | --- |
| IPv4 UDP checksum field is zero | Checksum absent under RFC 768 | Cathedral’s existing profile refuses it | Show the field and explain the profile refusal separately |
| Capture ends midway through DNS, original packet was longer | Available prefix and missing range | Never present a partial answer as complete | Preserve preceding fields, mark capture truncation |
| Valid packet from an unexpected peer | Valid wire facts | Reject for this transaction | Show peer and leave correlation open |
| IPv4 fragment without a complete datagram | Fragment coordinates | First profile declines reassembly | Report fragment, no fabricated UDP or DNS result |
| DNS response has TC set | Server indicates truncation | Return a distinct outcome, no implicit new contact | Distinguish server truncation from lost capture bytes |

Separate a checksum mismatch from unverifiable input and known offload metadata. Apply IPv6 checksum rules separately. Do not apply IPv4’s omitted-checksum rule to ordinary IPv6 UDP. Port 53 is a hint for dispatch. Record whether a protocol was explicitly selected, negotiated or guessed.

## 6. Delivery sequence and acceptance gates

1. **Two consumers of one DNS codec.** Implement a bounded DNS question and direct A/AAAA response profile over an already supplied datagram channel. Limit compressed name traversal, detect loops, preserve unknown record lengths, and match peer, ID and question. Distinguish NXDOMAIN, no data, unsupported referral or alias, timeout and truncation. Run a local fixture peer, an in-memory deterministic exchange and an offline payload reader. Compare expected facts against independently authored vectors. No public resolver is needed.
2. **First packet inspector.** Read classic pcap with explicit byte order, timestamp precision and supported link types. Start with Ethernet II, unfragmented IPv4, UDP and DNS. Add a headless command for selecting typed fields and explaining a finding back to packet bytes. Stream results, with an optional versioned JSON Lines export. Verify short captures at every boundary, odd lengths, padding, malformed lengths, unknown link types and budget exhaustion. Compare selected fields with independent fixtures and a pinned reference dissector where available.
3. **First frame producer and Cathedral integration.** Add writers and checksum validation. In a separate Cathedral change, preserve its strict profile behind the existing API. Compare old and new accept/refuse decisions and exact bytes before switching. Exercise revocation, queue pressure and the existing network lab on supported hosts. Add IPv6, ARP, ICMP or DHCP according to the first actual provider need. Keep old behavior until discrepancies have an explicit decision.
4. **Stateful analysis.** Introduce pcapng with section-local interfaces and timestamp resolution, then passive TCP sequence arithmetic, gaps, overlap ambiguity and bounded stream reconstruction. Exercise one-sided and midstream captures. Never silently fill missing bytes. Add DNS over a host TCP stream as a separate client feature. Neither requires implementing TCP congestion control.
5. **Conditional expansion.** Build an independent TCP endpoint only when a real provider needs to own transport below the socket API. Budget separate work for flow control, congestion, retransmission, interoperability and resource limits. Expand from a deterministic event list to a simulator only when a concrete scenario needs links or topology. Treat QUIC, TLS endpoints and HTTP/3 as separately reviewed projects with maintained providers.

For every supported profile, publish a short coverage table with the standard section, supported behavior, exclusions, fixture IDs and evidence type. Distinguish proved properties from tested behavior. Start with bounds, length arithmetic, canonical round trips and state budgets. Test native and Psi agreement, independent vectors, seeded replay and refusal paths. Shared code can reproduce the same mistake twice. Measure throughput, allocations and retained bytes separately for a client, selected fields and full analysis.

## 7. Scope decisions

**Network owns** protocol interpretations, codecs, selected endpoint and observer machines, capture *formats*, bounded evidence and deterministic test drivers. Protocol support is a matrix of capabilities. A dissector can ship without an endpoint.

**Consumers own** drivers, capture permissions, OS time and I/O, grant checks, secret access, retention policies, indexes, visualization, saved investigations and AI interaction. Aether can begin as a command-line consumer. An agent should be able to select a field, explain a result and retrieve the supporting ranges without loading the entire capture. Treat payloads as untrusted data, redact by default in exports and require explicit access for raw bytes.

**Defer** a graphical workbench, universal query language, arbitrary plugins, new socket ABI, broad RFC code generation, general-purpose network simulator and full kernel stack. Revisit each when a concrete consumer and acceptance test exist.

The first milestone succeeds when removing the inspector leaves the application working, removing the host adapter leaves the capture tests working, and both still agree on the same DNS facts.
