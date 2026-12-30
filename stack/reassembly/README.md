# Bounded IPv4 and IPv6 reassembly

Import `{network_reassembly}/reassembly.omg` for an optional, stateful step
between IP decoding and transport analysis. Supply only authorized capture
records or local simulation inputs. The table requires no clock or I/O
authority. It does not choose peers or establish that a source is trusted.

1. Start with a zeroed `Table`. Before each arrival, call
   `advance(@mutable table, monotonic_ms)` and consume the first
   `Expired.count` loss summaries. Time never moves backward.
2. Call `insert(@mutable table, scope, record_id, packet)` on an IP
   slice starting at its version byte. Choose a stable scope per observation
   domain, including interface or VLAN where appropriate. IDs must be nonzero.
3. On COMPLETE, consume the first `finding.length` bytes of `table.output`
   before the next completion. This is a complete IP packet suitable for
   `network_packet` inspection with link type 101. On PASSTHROUGH use the
   original IP slice instead, including for atomic IPv6 fragments.
   All other outcomes leave no consumable packet.

Call `earliest_record(@table, finding)` immediately after `insert` for
the first contributing record in arrival order. This is stable across
WAITING, DUPLICATE and COMPLETE for a datagram, even when the offset-zero
fragment arrives last. Other outcomes return zero. Use distinct nonzero
record IDs when retaining associations across successive datagrams.

For each successful assembly, `table.sources[0..finding.count]` lists
nonoverlapping payload spans in arrival order. Each gives a record ID,
input offset relative to that record's IP header, offset in the completed
packet and byte length. Add the link-layer header size of the individual
source frame when tracing evidence. The offset-zero fragment identified
by `first_record` supplies the IP prefix. IPv4 length, flags, offset and
checksum, IPv6 payload length and predecessor Next Header, and congestion
marking can be derived. Preserve original frames for byte-exact evidence.

## Choose a buffer size

The existing `Table`, `advance`, `insert` and `earliest_record` API
keeps four slots with 4,096 payload bytes each. `Table` and `Flow`
are transparent aliases for the same layouts at that size. For larger
datagrams choose `FullTable`, `advance_full`, `insert_full` and
`earliest_record_full`. The full profile reserves four 65,535-byte
payloads and a separate output buffer. Budget about 334 KiB including
headers and source spans on x86-64. The caller owns this memory.

The maximum IPv4 packet occupies 65,535 bytes **including** its header.
The maximum IPv6 packet here occupies 65,575 bytes including the fixed
40-byte header. IPv4 options and IPv6 extension headers before Fragment
reduce the allowed data. A larger prefix arriving after a high-offset
tail can invalidate an otherwise plausible datagram. Both profiles
check this before publication. Jumbograms are unsupported.

The [inspector](../../tools/inspect/guides/packets.md) selects the full
profile for `--reassemble`. The [TShark comparison](../../tests/differential/large-datagrams.mk)
checks maximum sizes, reversed fragment order, original record identities
and refusal when the span budget is exceeded.

## Policy and limits

- RFC 791 keys include scope, IPv4 addresses, protocol and ID. IPv4 header
  checksums are required. Identical payloads at the exact same offset,
  length and finality are DUPLICATE and never increase coverage. Other
  overlaps abandon the datagram. This conservative receiver policy avoids
  guessing which overlapping bytes a different stack kept.
- RFC 8200 keys include scope, IPv6 addresses and ID. Fragment Next Header
  comes from offset zero. Any overlap, even identical, abandons the entire
  datagram under RFC 5722. The Fragment header is removed. A preceding
  bounded extension chain is preserved. Direct UDP, ICMPv6 and TCP after
  Fragment are supported. RFC 7112 requires the complete upper-layer header
  in the first fragment. Other post-fragment protocols return UNSUPPORTED.
- All active slots expire 60 seconds after first arrival. Duplicates and
  later packets never extend this. Rejected keys stay quarantined until
  expiry. Expiry reports WAITING for incomplete flows or the original
  rejection, plus the earliest record, counts and known first fragment.
  No ICMP error is sent. A caller can decide how to handle loss.
- Four flows, two per scoped source, at most 64 disjoint fragments,
  the selected payload budget and 256 reconstructed header bytes per flow.
  LIMIT
  reports exhausted resources without evicting unrelated packets. SHORT
  input contributes no bytes. INVALID covers contradictory ends, mixed
  Not-ECT and ECN-capable fragments and structural errors. Any accepted
  CE marking is preserved. Fragment payloads cannot be empty.
- Transport checks, IP option policy, authentication and endpoint delivery
  remain separate. The table cannot distinguish ID reuse inside a live
  datagram. Scope and the timeout bound this ambiguity.

Run `make check-stack/reassembly`. Tests include two independent Ethernet
exchanges with valid UDP checksums, reversed arrival and padding, IPv6
extension repair, ECN, missing ranges, expiration, overlap quarantine and
resource refusal in native and Psi execution.
