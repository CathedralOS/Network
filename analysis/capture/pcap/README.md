# Classic PCAP

The `network_pcap` package reads and writes version 2.4 captures, in either byte order, with microsecond or nanosecond timestamps. It accepts every 16-bit LINKTYPE, including types with no dissector. No file handles or allocation are required.

Both readers return the same [numbered Record](record.omg).
Its case and field identifiers are available through Omega reflection.
The [external mapping](../../../tests/schema/) demonstrates exporting
packet coordinates to protobuf, including zero values. These IDs have
no effect on PCAP or PCAPNG bytes.

## Iterating

Import `pcap.omg` and `record.omg`. Zero-initialize a `Reader` and call `read(@mutable reader, bytes)` with the whole capture each time. Follow the returned `Record.status`.

| Status | Meaning |
| --- | --- |
| Metadata | A file header was consumed. Inspect `reader.format`. |
| Packet | Read `captured` bytes beginning at `offset`. The frame was shortened by the recorder if `captured < original`. |
| End | Exactly between records at the end of the supplied data. |
| Truncated | The header or stored record is incomplete. Retry with a longer view of the same prefix. |
| Invalid | Bad magic, zero snapshot length, invalid timestamp fraction or contradictory lengths. |
| Unsupported | Unknown version. |

Only Metadata and Packet advance `reader.position`. The record holds coordinates, so callers retain the backing bytes. Validate ranges when using these coordinates to index a separate slice. A short stored frame can be a complete capture record. Never index by original length.

The common `Record` represents time as `offset_seconds + timestamp / units_per_second`. For resolution below 128, units per second is 10 raised to resolution. Otherwise it is 2 raised to (resolution − 128). Classic PCAP always sets resolution to 6 or 9, has_time to true, and section, interface_id and offset_seconds to zero. Files can be out of timestamp order.

## Writing

Set `Format` with byte order, nanos, positive 32-bit snaplen, 16-bit link_type and link_flags. Use zero link_flags unless specifying FCS metadata. Readers preserve the high 16 bits of the link descriptor. Writers only accept zeros in reserved flag bits. Reserved file header words are ignored on read and zeroed on output.

Call `write_header(output, fmt)` once and then `write_packet(remaining, fmt, timestamp, original, payload)` for each record with the same format. Timestamp is the total number of ticks since the Unix epoch. Both return the number of bytes written or zero without modifying output. Payloads are copied exactly, with no record padding.

From the repository root run `omega build --compare-tests --build-dir build/pcap analysis/capture/pcap/build.omg`. The suite includes hand-authored opposite-endian fixtures, a maximum timestamp, a snapshot-truncated frame, malformed lengths and fractions, retry after a short input and refused writes.

## Rolling input

Call `read_window(@mutable reader, bytes, base)` to use a bounded window. The first byte of the supplied slice corresponds to file offset `base`. The initial base is zero. Keep the current record or block including its header until the reader advances. Only bytes before `reader.position` can be discarded. Offsets in the returned record and the reader remain absolute. Subtract the base before indexing into a retained window.

At the end of an intermediate window, End and Truncated both request more bytes. At true EOF, End means successful completion and Truncated means a partial capture. An invalid base or a window extending beyond the 64-bit coordinate range is refused without advancing. The original `read` entry point uses base zero.

## Segment boundaries

[series.omg](series.omg) offers `plan(format, records, room)` for
[rotation and ordered replay](../../../tools/segments/). Supply the format
from a validated header, a slice beginning at a packet header and remaining
packet and byte budgets excluding the global header. `Batch.packets` and
`Batch.bytes` cover a prefix of complete records even on error. Consume
that prefix once. `End` takes the entire view, `Truncated` needs more
bytes and `Limit` needs a fresh segment. A limit with zero progress in
a fresh segment means the next record cannot fit. `Invalid` stops at
the next record without forwarding its bytes.
