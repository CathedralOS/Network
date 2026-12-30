# Offline packet inspector

Build the Linux x86-64 command from the Network root. Supply a local classic PCAP or PCAPNG file of any size representable by a 64-bit byte offset. Each line of standard output is one packet. An optional exact field name projects the fields on every packet. Repeated names preserve every occurrence in order. An absent field yields an empty array. Omitting the field or passing an empty string includes all available fields.

```sh
omega build --build-dir build/inspect tools/inspect/build.omg
build/inspect/inspect example.pcap
build/inspect/inspect example.pcapng dns.id
build/inspect/inspect --fields
build/inspect/inspect tests/replay/dns.pcap --where dns.answer.ttl
build/inspect/inspect tests/replay/dns.pcap dns.answer.ttl --where udp.src_port=53
```

The syntax is `inspect FILE [FIELD] [--where NAME[=DECIMAL]]`. Run `inspect --fields` without a capture to list one JSON object per known field, for example `{"version":1,"id":20,"name":"udp.src_port"}`. Predicates use exact case-sensitive names. An unknown predicate name is an error. A bare name tests existence. Equality accepts 1–20 decimal digits in the unsigned 64-bit range. See [predicate semantics](../../analysis/query/README.md).

Packet selection precedes field projection. The last command above selects only packet 2, whose UDP source port is 53, and exports its DNS answer TTL of 300. Original packet numbers and byte offsets are preserved. No match yields an empty output stream with exit code zero.

Example output for the filtered synthetic query in [tests.omg](tests.omg)

```json
{"version":1,"packet":1,"section":0,"interface":0,"link_type":1,"offset":40,"captured":59,"original":59,"time":{"ticks":"1000002","resolution":6,"offset_seconds":"0"},"status":"ok","dns_by_port":true,"fields":[{"id":30,"name":"dns.id","offset":42,"length":2,"value":"4660"}]}
```

Packet numbers begin at one in file order. Section and interface IDs begin at zero. The packet starts at the top-level file offset. Each field gives its frame-relative offset and number of bytes. For the example, the DNS transaction ID occupies file bytes 82 and 83. A derived field can point to its contributing bytes. Numeric field values and 64-bit timestamps are decimal strings to preserve precision across JSON runtimes. Time is null for untimed packets. Units and offsets follow the [record model](../../capture/pcap/README.md).

Packet status describes the [dissector](../../analysis/packet/inspect.omg) result. For example, `ok` permits a reported bad IPv4 checksum. `dns_by_port` records whether port-based dispatch selected DNS. The inspector exports no raw payload bytes or strings from the capture. Addresses and other decoded metadata can still be sensitive.

| Exit | Meaning |
| --- | --- |
| 0 | All capture records processed. Inspect individual packet statuses. |
| 2 | Invalid arguments, path over 4096 bytes or field over 128 bytes |
| 3 | File open, read or close failed |
| 4 | Record or block exceeds the 1 MiB window, offset overflow or another resource limit |
| 5 | Malformed, incomplete or unsupported capture |
| 6 | Packet export failed, including an output line over 8192 bytes |

Diagnostics go to standard error. A late error can leave earlier complete lines on standard output. Check the process exit code before treating a result as complete.

The host adapter reads the requested file and uses process arguments, process exit and standard streams. Omega’s current `Filesystem::open` signature also declares write and mutation authorities. The adapter uses the read-only open path and performs no file writes. Capture and analysis packages have no file or network access.

Run `omega build --compare-tests --build-dir build/inspect-tests tools/inspect/build.omg` for exact JSON projection and timestamp regression tests.

## Streaming larger captures

The inspector reads sequentially and retains a 1 MiB window. Each classic packet including its 16-byte header or each complete PCAPNG block must fit. Header, payload and block trailer splits across reads are handled by retaining an incomplete suffix. Previously emitted records are discarded. Positions, packet numbering, predicates, section boundaries and interface clocks survive refills. The packet dissector has a separate 262,144-byte frame budget and can report `limit`.

On Linux, `inspect /dev/stdin` can consume a finite, authorized offline capture from a pipe. The input must reach EOF for successful completion. The [streaming benchmark](../../benchmarks/capture/) exercises inputs beyond the 32-bit offset range without storing them on disk.
