# Passive conversations

The `network_conversations` package consumes [packet reports](../packet/) and associates TCP and UDP observations in capture order. It owns no sockets and retains no borrowed buffers.

Initialize a zeroed `observe.omg` Table. For each frame call `observe(@mutable table, scope, packet_id, @report)`. IDs are unique increasing nonzero file-order numbers. A scope contains PCAPNG section and interface indices, both zero for classic PCAP. The returned observation names the conversation by its first packet and indicates direction. Zero means skipped or over budget.

For a stable external representation, see the [protobuf guide](../../tools/inspect/guides/protobuf.md).
Field numbers belong to each passive record. Keep the packet, direction,
scope, clock and opening IDs stable even across declaration moves.
`Table` and `Cell` contain internal indices. Export the observations and
selection evidence separately from those structures.

## Identity and accounting

- Group by capture scope, VLAN depth and IDs, IP version, transport and unordered address/port pair. The first sender is A. Forward means A to B. No client/server role is inferred. For identical endpoint pairs only the forward direction is distinguishable. IPv4 and IPv6 addresses use network-order integers with IPv4 in the low word.
- A new TCP SYN with a different initial sequence in its direction, or after an observed reset or two FINs, starts a new entry. Keep an exact opening retransmission or a SYN on the still unobserved reverse direction together. These rules cannot disambiguate every midstream reuse. UDP observations stay grouped for the entire capture.
- Per direction, count packets, captured and original frame bytes, observed transport payload bytes and capture-truncated frames. Payload excludes headers and padding. Retransmissions contribute to byte totals. Counters saturate at the u64 limit. Checksum observations do not decide delivery.
- Skip fragments, packets without a complete supported transport header and lengths that cannot fit the original frame. At 4096 retained conversations, new tuples increment the limited packet count. Existing conversations continue to update without eviction.

## Size a listing for a busy capture

For more than 4096 rows use [listing.observe](listing.omg). Start with
a zeroed Listing and a zeroed slice of 1 to 1,048,576 Cells. Pass the
same slice for every packet, including those that fail a display
predicate. The returned slot is one-based. Read
`cells[slot - 1].conversation` only for a nonzero slot. Use the
adjacent history for optional [handshake timing](timing.omg).
The [inspector](../../tools/inspect/views/conversations.omg) evaluates the
filter against the resulting identity and updates timing for both directions.

Each cell holds a bucket head independent of its row, and a link to
an earlier entry. A match checks the complete scoped tuple. Different
initial sequences create separate TCP incarnations. Filtering never
evicts or reassigns a row. After capacity is reached, `limited` counts
omitted packets and existing flows still accumulate. To change capacity,
restart at the beginning with fresh storage. Do not reuse a listing across
captures.

## Follow one conversation

When the selected packet is available before the scan, call
`target(scope, id, @report)` in [observe.omg](observe.omg). A zero
`expected.first` means the packet has no eligible TCP tuple. Otherwise
feed `track` all reports in capture order from the beginning. Accept
observations only when `first` matches the requested ID. An opening
retransmission keeps its original ID, and a subsequent reuse freezes
the selected counts in `current`. This tracker has one slot and does
not assign global stream numbers. The [inspector](../../tools/inspect/views/target.omg)
uses it when a requested conversation might exceed the table limit.

Use one zeroed `follow.omg` Pair for the selected TCP conversation. Call `push` only when the observation matches its ID. Provide the same captured frame and its report’s transport descriptor. The pair separates the two directions and delegates to the [bounded TCP observer](../tcp/). Each direction retains a 4096-byte window, counts repeated and disputed bytes and reports rejected observations. A gap has no value. Disputed bytes retain first and alternative observations. Automatic retirement would erase provenance, so this profile does not retire earlier data.

Run `omega build --compare-tests --build-dir build/conversations analysis/conversations/build.omg` in the repository root.

When Linux cooked SLL2 captures carry an interface index, it also scopes
the conversation. Within a single PCAPNG interface this prevents two
devices with the same addresses, ports and VLANs from being merged. A
zero index records the absence of device information, as with SLL1.

## Indexed lookup and endpoints

The table preserves first-observation order in 4096 entries. An 8192-bucket
index groups unordered endpoint pairs. Each lookup checks the full scoped
key and packet direction. Hash collisions cannot combine distinct tuples.
Bucket chains have an explicit traversal budget. Superseded entries stay
available for export, and a new SYN can start a new entry in the same
bucket. A zeroed table is ready for use. Keep its entries, heads and links
together throughout accumulation.

After the last observation, call
`endpoints.collect(@mutable totals, @table)` with a fresh zeroed
`endpoints.Table`. It has capacity for both endpoints of every retained
conversation, up to 8192 unique scoped address and port pairs. The scope
also includes transport and IP version. Each row names its earliest and
latest participating frame and number of retained conversations. The
sent and received totals use the same wire observation rules as a
conversation. For identical source and destination endpoints one
conversation contributes to both totals and counts once.

The two tables use fixed memory and the endpoint table is needed only
when collecting endpoints. A false return rejects a nonempty destination
or an invalid or over-capacity source. Inspect the conversation table's
skipped and limited counts for evidence omitted before aggregation.

## Conversation clocks and TCP openings

For timing, keep one zeroed [timing.Entry](timing.omg) per occupied table
slot. `observe.Observation.slot` is one-based, zero for skipped and limited
packets. It stays stable for the lifetime of the table, including after a
tuple is reused. Call `timing.observe` for each tracked frame with its entry,
observation, packet ID, report, explicit timestamp and selection flag.
Selections count matching frames without changing identities or clocks.

A clock counts timed and untimed records, tracks minimum and maximum ticks
and counts strict decreases in file order. Mixed timestamp resolutions or
offsets mark the clock unusable. Keep ticks exact using the capture clock.
A span includes only timed frames. Two packets alone cannot establish
whether an untimed packet fell inside that span.

The optional initial RTT estimate expects the first three TCP segments to
be a SYN, a reverse SYN-ACK and a forward ACK. Both SYNs must carry no
payload. The final ACK may carry data. Check the acknowledgment fields and
the final sequence with 32-bit wraparound. A repeated SYN, invalid ACK or
unexpected ordering marks the opening ambiguous. No inference is made
for midstream captures. The packet IDs can establish the observed opening
even if a timestamp is absent or decreasing, in which case `measured`
returns false. This measures the span at the capture point, without
assuming one-way transit times or inferring endpoint state.

### Aggregate a caller-sized listing

Use [endpoint_index.collect](endpoint_index.omg) for a larger input.
Supply a fresh zeroed slice with space for two endpoint cells per
retained conversation and the populated prefix length of the input.
Check `valid` before reading the first `count` rows. The maximum is
2097152 endpoint slots for 1048576 conversations. A short slot array
or an impossible input count fails before the first insertion.

Both collectors share [identity and counter updates](endpoints.omg).
They group by section, interface, device, VLAN stack, address family,
transport, IP address and port. A single endpoint talking to itself
counts one conversation and participates in both directions.

## Stream numbers

A retained conversation also has a zero-based `stream` counted separately
for TCP and UDP in first-observation order. Numbering covers all scopes
in that table. A superseding SYN receives a new stream, and opener
retransmissions keep their existing number. Stream zero is valid.
`Observation.slot` indexes the table and `Conversation.first` is the
capture packet number used by follow. These identifiers serve distinct
purposes. Observe every frame before filtering to reproduce the same
stream numbers. Different grouping rules for tunnel headers, missing
segments or endpoint reuse can yield different numbers in other tools.

## Bounded packet index

[packet_index.omg](packet_index.omg) stores one compact, fixed-size
`PacketEntry` per indexed capture packet (file offset, timestamp,
resolution, clock offset, protocol bitmask, captured/original lengths,
flow ID, stream number, ports, transport protocol, and flags) in a
caller-supplied slice (`DEFAULT_CAPACITY` 65,536 up to `MAX_CAPACITY`
4,194,304 entries) with zero host I/O (`reaches none`). `record_packet`
preserves total packet/byte accounting and marks `IndexSummary.truncated`
when a capture exceeds caller capacity instead of evicting earlier entries.

[packet_index_wire.omg](packet_index_wire.omg) defines the pure, formally
verified `OMGIDX01` persistent wire format (`192`-byte header with capture
size and head/tail 4 KiB SHA-256 fingerprint, fixed `64`-byte `PacketEntry`
records, fixed `192`-byte `Conversation` records, and a `16`-byte streaming
two-lane integrity trailer) used by `inspect --session --index-file PATH`.


