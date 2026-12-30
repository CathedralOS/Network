# PCAPNG

Import `network_pcapng/pcapng.omg` and `network_pcap/record.omg` through the two package dependencies. Use the [classic PCAP iteration contract](../pcap/README.md) with this package’s `Reader`. Retain the same input prefix throughout a read. Neither package requests host services.

## Supported profile

- Section Header Blocks version 1.0, either byte order, declared or unspecified section lengths. The first section has index zero. Each new header determines byte order and starts numbering interfaces at zero.
- Interface Description Blocks with LINKTYPE, snapshot length, decimal or binary timestamp resolution and signed seconds offset. The default resolution is microseconds. Snapshot length zero means unlimited.
- Enhanced Packet Blocks with original length, captured length, section and interface IDs, raw 64-bit timestamp and zero-copy payload coordinates. The two timestamp words are always high then low. Each word uses section byte order.
- Simple Packet Blocks use interface zero and expose `has_time == false`. The captured size is derived from original length and the interface snapshot limit.
- Unknown blocks with valid framing are skipped as Metadata. Obsolete Packet Blocks and unsupported versions return Unsupported. Unknown options are skipped after checking their lengths. No private block semantics, name lookup, secrets interpretation or annotation export.

The reader validates block alignment, trailing length, options, interface references and packet extent before committing state. A bad input does not advance the reader. Resource bounds are 32 interfaces per section and 256 options per recognized block including the end marker. Exceeding either returns Limit. Only the first `count` interfaces belong to the current section.

## Writing

Use a zero-initialized `writer.omg` Writer. Supply a fresh remaining slice to each operation.

1. `section(@mutable w, output, little)` writes a 28-byte header with unspecified section length.
2. `describe(@mutable w, output, iface)` writes a 44-byte interface including both time options. Its ID is the previous value of `w.count`.
3. `packet(@w, output, id, timestamp, original, payload)` writes an Enhanced Packet Block using that interface’s raw timestamp units and zero padding. Its size is 32 bytes plus the captured length rounded up to a multiple of four.

All writers return bytes committed, or zero on refusal without changing the output or writer.

Validate with `omega build --compare-tests --build-dir build/pcapng capture/pcapng/build.omg`. Tests cover independent hand-authored captures, both section byte orders in one file, binary timestamps, signed offsets, invalid framing and options, unknown blocks and bounded resources.

## Rolling input

Call `read_window(@mutable reader, bytes, base)` to use a bounded window. The first byte of the supplied slice corresponds to file offset `base`. The initial base is zero. Keep the current record or block including its header until the reader advances. Only bytes before `reader.position` can be discarded. Offsets in the returned record and the reader remain absolute. Subtract the base before indexing into a retained window.

At the end of an intermediate window, End and Truncated both request more bytes. At true EOF, End means successful completion and Truncated means a partial capture. An invalid base or a window extending beyond the 64-bit coordinate range is refused without advancing. The original `read` entry point uses base zero.
