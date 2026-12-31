# PCAPNG

Import `network_pcapng/pcapng.omg` and `network_pcap/record.omg` through the two package dependencies. Use the [classic PCAP iteration contract](../pcap/README.md) with this package’s `Reader`. Retain the same input prefix throughout a read. Neither package requests host services.

## Supported profile

- Section Header Blocks version 1.0, either byte order, declared or unspecified section lengths. The first section has index zero. Each new header determines byte order and starts numbering interfaces at zero.
- Interface Description Blocks with LINKTYPE, snapshot length, decimal or binary timestamp resolution and signed seconds offset. The default resolution is microseconds. Snapshot length zero means unlimited.
- Enhanced Packet Blocks with original length, captured length, section and interface IDs, raw 64-bit timestamp and zero-copy payload coordinates. The two timestamp words are always high then low. Each word uses section byte order.
- Simple Packet Blocks use interface zero and expose `has_time == false`. The captured size is derived from original length and the interface snapshot limit.
- Decryption Secrets Blocks (`0x0000000a`) validate fixed framing, padded secrets length, and options before returning `Metadata`. Call [secrets.inspect](secrets.omg) on the retained block to read `secrets_type` (such as `TLS_KEY_LOG = 0x544c534b`) and the zero-copy payload span; write one with `writer.secrets(@w, output, secrets_type, payload)`. This package never interprets or applies secret material.
- Unknown blocks with valid framing are skipped as Metadata. Obsolete Packet Blocks and unsupported versions return Unsupported. Unknown options are skipped after checking their lengths. No private block semantics or automatic name lookup.

The reader validates block alignment, trailing length, options, interface references and packet extent before committing state. A bad input does not advance the reader. Resource bounds are 32 interfaces per section and 256 options per recognized block including the end marker. Exceeding either returns Limit. Only the first `count` interfaces belong to the current section.

## Compare independent clocks

Use [calibration.project](calibration.omg) with two pairs of readings
and one observation from the second clock. Create each Instant with
`epoch.parse` or `order.instant`. Check `calibration.valid` before
starting a stream. Projection independently checks both intervals and
reports invalid anchors, missing readings and observations outside the
measured interval. See the [inspector example](../../../tools/inspect/guides/captures.md#correct-the-second-clock)
for units, rounding and how to interpret the residual.

## Writing

Use a zero-initialized `writer.omg` Writer. Supply a fresh remaining slice to each operation.

1. `section(@mutable w, output, little)` writes a 28-byte header with unspecified section length.
2. `describe(@mutable w, output, iface)` writes a 44-byte interface including both time options. Its ID is the previous value of `w.count`.
3. `packet(@w, output, id, timestamp, original, payload)` writes an Enhanced Packet Block using that interface’s raw timestamp units and zero padding. Its size is 32 bytes plus the captured length rounded up to a multiple of four.

For annotated captures, use `named(@mutable w, output, iface, name)`
in place of `describe` and `annotated(@w, output, id, timestamp, original,
payload, comment)` in place of `packet`. Both take one nonempty UTF-8 value
through 65,535 bytes without NUL. Reserve 48 bytes plus the padded name
for an interface and 40 bytes plus the padded payload and padded comment
for a packet. The option, its zero padding and the output lengths are
committed together.

`statistics(@w, output, id, sample)` writes an interface observation.
Provide the sample time in interface ticks. Supply at least one of
the seven optional readings. Use `Reading::Absent` for an unknown
counter and `Reading::Value { n: 0 }` for a measured zero. Reserve
28 bytes plus 12 per present reading. This operation records the values
the provider supplies and does not infer loss from packet numbers.

All writers return bytes committed, or zero on refusal without changing the output or writer.

Validate with `omega build --compare-tests --build-dir build/pcapng analysis/capture/pcapng/build.omg`. Tests cover independent hand-authored captures, both section byte orders in one file, binary timestamps, signed offsets, invalid framing and options, unknown blocks and bounded resources.

## Rolling input

Call `read_window(@mutable reader, bytes, base)` to use a bounded window. The first byte of the supplied slice corresponds to file offset `base`. The initial base is zero. Keep the current record or block including its header until the reader advances. Only bytes before `reader.position` can be discarded. Offsets in the returned record and the reader remain absolute. Subtract the base before indexing into a retained window.

At the end of an intermediate window, End and Truncated both request more bytes. At true EOF, End means successful completion and Truncated means a partial capture. An invalid base or a window extending beyond the 64-bit coordinate range is refused without advancing. The original `read` entry point uses base zero.

## Packet subsets

After `read_window` accepts a complete block, pass that block alone to
`selection.prepare(@mutable block[..], reader.little)`. Call this after
packet filtering, while the input is still retained. Use a writable copy if
the original block is still needed. The operation mutates only the consumed
block. Keep advancing the input by its original length. Write only the
returned prefix when `valid` is true. Zero length omits an auxiliary block.

Keep **every** section and interface block, including empty sections and
interfaces without matching packets. The helper preserves their order and
byte order. Section lengths become unspecified. No-copy custom options
19372 and 19373 are removed from retained blocks and both block lengths
are updated. Simple and Enhanced packet data and copyable options stay
intact. Standalone name resolution, interface statistics, secrets, custom
and unknown blocks are omitted.

This helper rechecks framing and option bounds. The caller's original
reader must validate the section, interface IDs and packet extents before
selection. Filtering does not sanitize packet contents, options or padding.

## Stored address names

The general reader skips standalone name tables as auxiliary blocks.
To examine one accepted [Name Resolution Block](names.omg), retain its
whole byte range, run `blocks.inspect_window` on it at offset zero with
the current section byte order, and call `names.inspect`. Require End
before publishing any binding. From a zeroed Cursor, call `names.next`
until End. Each Binding gives a four- or sixteen-byte network address
and one UTF-8 name. Multiple names can share an address. All offsets
refer to this block. The End result points past the required record
terminator to the options.

This profile accepts IPv4 and IPv6 records. It rejects incomplete
addresses, empty or unterminated names, invalid UTF-8, malformed option
framing and unsupported record kinds. The limits are 2,048 bytes per
name, 65,536 names per block and 256 option entries. A stored name is
untrusted file metadata. It provides no evidence of current DNS state.

Use `selection.with_names` only if authorized to copy the **entire**
section's name tables. It applies the same option removal rules as
`selection.prepare`. It retains all aliases, including those unrelated
to the selected packets. See the [command examples](../../../tools/inspect/guides/captures.md#stored-address-names).

## Comparing capture clocks

[order.omg](order.omg) computes an `Instant` from a classic or PCAPNG
record via `instant(packet)`. Check `valid` before
`earlier(@left, @right)`. An untimed record or resolution above 255 gives
an invalid instant. Comparisons involving either invalid operand return
false. The caller decides whether clocks can be compared and how to handle
exact ties. [segments merge](../../../tools/segments/) provides one such policy.

The key adds the signed interface offset after dividing ticks into whole
seconds and a fractional part. A fixed positive bias and a 128-bit sum
preserve negative results and sums larger than 64 bits. Every valid
denominator divides 10^127. Eight base-10^16 chunks represent up to 128
decimal places exactly. Long division uses steps of at most 16 decimal
or binary places. Each divisor divides the radix, so the remainder can be
scaled and added to the next quotient chunk without a wide product.

## Decimal epoch seconds

[epoch.omg](epoch.omg) parses and formats exact, signed decimal Unix
seconds for either capture format. `parse(bytes)` returns the same
`Instant` used in ordering. Check `valid` before comparison. Supply an
optional minus sign, 1–20 decimal digits, and optionally a dot followed
by 1–127 digits. The supported range is −9223372036854775808 through
27670116110564327422 seconds, inclusive. These are the extremes of a
signed 64-bit offset plus an unsigned 64-bit count of whole seconds.

`render(@instant)` returns a fixed buffer and its used length. Zero
length signals an invalid instant. Output always has at least nine
fractional digits and keeps every nonzero digit beyond nanoseconds.
Negative fractional times use a minus sign on the full magnitude. The
tests round-trip both one tick and the maximum tick count at every binary
and decimal resolution code.

## Annotations and loss counters

Pass the exact retained block to [metadata.read](metadata.omg) immediately
after a successful `read_window`. Use the current Reader and fresh Details
storage. Discard the result on failure. Option spans are relative to the
start of that block. Add its original file offset for absolute coordinates.
Comments retain wire order and may repeat. Interface IDs start at zero
again after a new Section Header Block.

The reader now recognizes Interface Statistics Blocks. It checks the fixed
length, interface reference and options before advancing. Options 2–8
are singletons of eight bytes. Start, end and observation timestamps use a
high word followed by a low word. Counters use ordinary section byte order.
For Enhanced Packet Blocks, flags and queue are four-byte singletons.
Packet ID and drop count are eight-byte singletons. A second occurrence or
wrong width is invalid. The `present` array distinguishes an absent counter
from a recorded zero. Index it by option code and use `counter(kind, code)`
for the corresponding name.

An interface sample describes the original observation interval. Never add
successive samples or packet drop counts together without knowing the
capture provider's semantics. A filtered subset still omits statistics
blocks since their counts would describe the source rather than the subset.

## Compare timestamps across captures

Pass records to [`order.instant`](order.omg), then use
[`epoch.difference(before, after)`](epoch.omg). The numbered result
represents `after - before`. A missing time produces `Unknown` (1).
The direction cases `Earlier` (2), `Equal` (3) and `Later` (4) distinguish
negative, zero and positive differences. The magnitude is unsigned
whole seconds and eight consecutive 16-digit fractional groups, most
significant first. The last digit is always zero. Whole seconds may
exceed a 64-bit integer when signed interface offsets differ.

For storage in a format without a 128-bit integer, use
`epoch.duration` to render exact decimal seconds. A text length of zero
indicates an unknown or invalid value. See [paired capture output](../../../tools/inspect/guides/captures.md#compare-packet-clocks)
for a consumer and [clock tests](tests.omg) for extreme offsets and
borrowing across all 127 fractional places.

### Write corrected timestamps

For [calibrated merge](../../../tools/segments/#merge-recordings-from-different-clocks)
use [recording.select_clock](recording.omg) before describing an output
interface. Require a valid result, set resolution 9 and use the returned
signed seconds offset. The writer uses offset zero when possible.
Otherwise it takes the latest whole-second origin at or before the
first reference anchor, capped at the largest signed offset. A range
that still exceeds the unsigned tick limit fails.

Call `recording.encode` on each successfully projected instant. Check
`valid` before writing `timestamp`. A zero tick is a valid reading.
The encoder rejects fractional nanoseconds and out-of-range readings.
Keep the unmodified input clock for checking the original packet order.
