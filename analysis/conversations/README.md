# Passive conversations

The `network_conversations` package consumes [packet reports](../packet/) and associates TCP and UDP observations in capture order. It owns no sockets and retains no borrowed buffers.

Initialize a zeroed `observe.omg` Table. For each frame call `observe(@mutable table, scope, packet_id, @report)`. IDs are unique increasing nonzero file-order numbers. A scope contains PCAPNG section and interface indices, both zero for classic PCAP. The returned observation names the conversation by its first packet and indicates direction. Zero means skipped or over budget.

## Identity and accounting

- Group by capture scope, VLAN depth and IDs, IP version, transport and unordered address/port pair. The first sender is A. Forward means A to B. No client/server role is inferred. For identical endpoint pairs only the forward direction is distinguishable. IPv4 and IPv6 addresses use network-order integers with IPv4 in the low word.
- A new TCP SYN with a different initial sequence in its direction, or after an observed reset or two FINs, starts a new entry. Keep an exact opening retransmission or a SYN on the still unobserved reverse direction together. These rules cannot disambiguate every midstream reuse. UDP observations stay grouped for the entire capture.
- Per direction, count packets, captured and original frame bytes, observed transport payload bytes and capture-truncated frames. Payload excludes headers and padding. Retransmissions contribute to byte totals. Counters saturate at the u64 limit. Checksum observations do not decide delivery.
- Skip fragments, packets without a complete supported transport header and lengths that cannot fit the original frame. At 4096 retained conversations, new tuples increment the limited packet count. Existing conversations continue to update without eviction.

## Follow one conversation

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
