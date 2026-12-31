# Selecting packets

The pure `network_query` package evaluates expressions over a [packet report](../packet/inspect.omg) and optionally its captured frame. It does not resolve hostnames, read files or transmit packets.

| Starting point | First decision | Next owner |
| --- | --- | --- |
| Parse a `--where` expression | [display.omg](display.omg) groups terms | [term.omg](term.omg) checks operators and literal types |
| Resolve a field or protocol | [catalog.omg](catalog.omg) lists names and types | [selectors.omg](selectors.omg) selects wire fields and aliases |
| Test a repeated field | [occurrence.omg](occurrence.omg) selects occurrences | [term.omg](term.omg) compares values |
| Compare fields | [reference.omg](reference.omg) checks types and resolves the right operand | [display.omg](display.omg) tests the selected pairs |
| Find bytes inside a packet | [contains.omg](contains.omg) bounds the span and compiles the literal | [display.omg](display.omg) chooses the frame or reconstructed DNS message |
| Match a time or flow | [metadata.omg](metadata.omg) reads packet context | [display.omg](display.omg) supplies context to the term |
| Query a completed stream event | [event_schema.omg](event_schema.omg) resolves field IDs, profiles and types | [stream_fields.omg](stream_fields.omg) names each slot populated by [the adapters](../../tools/inspect/views/events/README.md) |
| Filter rows from multiple applications | [profiles.omg](profiles.omg) checks the comparisons against available decoders | [display.omg](display.omg) evaluates a row for its active profile |
| Group latency samples | [grouping.omg](grouping.omg) resolves one key, including full IPv6 addresses | [Response statistics](../statistics/#response-groups) keep exact groups |
| Select `--tsv` or `--values` columns | [projection.omg](projection.omg) checks field and scope | [catalog.omg](catalog.omg) provides display names |

## Filter rows from several decoders

Parse once, then validate a list of available profiles with
`profiles.accepts` and any requested columns with `profiles.projects`.
Evaluate each row with `display.matches_profile`
using that row's profile, packet, event fields and borrowed text.
For example, both RESP2 and Git can contribute rows to one report.

```omega
use {network_query}/display.omg;
use {network_query}/observed.omg as event;
use {network_query}/profiles.omg;

let available: [u16; 2] = [|event|::RESP, |event|::GIT];
let predicate: |display|::Program = |display|::parse("git.command || resp.type");
let valid: bool8 = |profiles|::accepts(@available[..], @predicate);
```

Each comparison must have a supporting profile, including both field
operands. An absent field fails its comparison on the current row.
Boolean negation still applies. Borrowed text has an owner, so a topic
predicate cannot read an HTTP path supplied through the same argument.
The ordinary `Program.scope` check remains appropriate for single-decoder
reports. [Inspector examples](../../tools/inspect/guides/timeline.md#filter-application-events)
cover service bindings and packet evidence.

## Stream field IDs and migration

Use names to persist a display selection. Packet IDs retain their own
namespace. An event ID, a catalog position and an ordinal in the event
schema have different meanings. For example, event ID 512 identifies
`http2.wire_length` at ordinal 254. Only registered IDs have storage.
Enumerate `1..COUNT` inclusive in [event_schema.omg](event_schema.omg)
with `at(ordinal)`. The inverse `ordinal(id)` returns zero for missing IDs.
Read a numeric value during enumeration with `value_at(@fields, ordinal)`.
The public spelling and profile come from `name(id)` and `family(id)`.

```omega
use {network_query}/catalog.omg as catalog;
use {network_query}/event_schema.omg as schema;
use {network_query}/observed.omg as event;

// In a producer with an observed wire length
mutable fields: |event|::Fields;
let id: u16 = |catalog|::observed_id("http2.wire_length");
|schema|::set(@mutable fields, id, 42);
let stored: |event|::Value = |schema|::get(@fields, id);
```

* For new consumers, resolve names with `catalog.observed_id` and projected
  fields with `projection.event_id(detail)`. Both return `u16`, with zero
  indicating no event field. Use `schema.get` for numeric values, check
  `present` before reading `number` and call `display.event_duration` for
  exact durations. Unknown IDs read as absent. Strings still require
  explicit predicates or projections.
* To get the extra catalog position, use `catalog.event_column(id)`
  or `projection.catalog_position(detail)`. Look up its name with
  `catalog.extra_name(position)`. Diagnostics follow `catalog.EVENT_END`.
  Enumerate all fields through `catalog.LAST`, including the packet prefix.
* The byte readers `catalog.observed`, `observed.get`, `observed.set`,
  `display.duration`, `observed.LAST` and existing constants keep their
  signatures and values. The original numeric arrays remain in place.
  High IDs leave both `Detail.observed` and `Detail.position` at zero.
  `catalog.observed` also returns zero for these names. Never truncate an
  ID to get a byte value.
* Existing zero-initialized locals and literals with a `..` tail work
  unchanged. Exhaustive literals need `Detail.extended` (zero for byte IDs)
  and `Fields.additional` (zero-initialized). The latter adds 808 bytes per
  event on x86-64 for the 89 additional fields. Code reading compiled
  `Term.observed` or `reference.Operand.observed` directly should use
  `u16` locals.

See [the adapter guide](../../tools/inspect/views/events/README.md#add-an-event-field)
to register a new field.

## Display expressions

[catalog.omg](catalog.omg) enumerates accepted field and predicate names
from position 1 through `LAST`. Skip `unknown` holes. `kind(position)`
describes the literal type. Positions through `MAX_FIELD_ID` are stable
packet IDs. Extra predicate positions can change across builds. Use
their names for persistence. The CLI exposes this catalog as
`inspect --filters`.

Import `{network_query}/display.omg` as `display`. Compile once with `|display|::parse(expression)`, check `program.valid` and evaluate with `|display|::matches(@program, @report, frame)`. Supply the same captured bytes used to construct the report. An invalid program matches nothing. `|display|::all()` explicitly selects all packets.

| Expression | Selection |
| --- | --- |
| `dns.id && !dns.answer.ttl` | A DNS ID is present and no answer TTL was observed |
| `(udp.src_port == 53 || udp.dst_port == 53) && dns.answers >= 1` | A UDP endpoint uses port 53 and the DNS header declares answers |
| `ipv4.src = 192.0.2.0/24 && eth.dst = 02:00:00:00:00:02` | Source prefix and destination Ethernet address match |
| `ipv6.src == 2001:db8::/32 && !ipv6.fragment_id` | IPv6 prefix with no observed fragment ID |
| `frame.contains=6578616d706c65` | The captured frame contains the bytes of the ASCII label `example` |

Bare fields test existence. Comparisons accept `=`, `==`, `!=`, `<`, `<=`, `>` and `>=`. Every comparison, including `!=`, requires at least one occurrence satisfying it. With VLAN values 8 and 9, both `vlan.tci=8` and `vlan.tci!=8` succeed. Use `!(vlan.tci=8)` to require no matching occurrence, including when the field is absent. A truncated packet can have partial evidence. Absence describes the report.

Parentheses override the usual precedence of `!`, then `&&`, then `||`. Spaces and tabs around terms and operators are optional. Numeric fields use unsigned decimal values as below. Address fields additionally accept dotted IPv4 or colon-separated two-digit hexadecimal MAC octets as applicable. The filter aliases `ipv6.src` and `ipv6.dst` combine the reported high and low words and accept IPv6 literals. IP comparisons with a CIDR suffix compare the specified prefix and require equality or inequality. Host bits outside the prefix are ignored. Address parsing reuses the [URL package's literal parser](../../protocols/url/host.omg).

Programs accept up to 2048 input bytes, 64 instructions including logical operators, 32 nested parentheses and 256 parser steps. Compilation uses a bounded work stack (128 pending items). Evaluation uses a separate stack of 64 booleans.

String event fields and `dns.qname` also support bounded linear-time regular expression matching via `~=` and `!~` ([regex.omg](regex.omg): `^`, `$`, `.`, `*`, `+`, `?`, character classes `[...]`/`[^...]`, `\d`/`\w`/`\s`/escapes, and top-level alternation `|` with zero backtracking, max 128 pattern bytes, 62 atoms, and 8 branches). Numeric comparisons also accept LHS binary arithmetic (`+`, `-`, `*`, `/`, `%`) between a numeric field and a constant or second numeric field (for example, `ipv4.length - ipv4.header_length >= 50` or `frame.length - frame.captured > 0`), failing closed on subtraction underflow or division/modulo by zero.

## Byte searches

[Choose the search span](contains.omg) before specifying the literal.
With `contains` as an infix operator, separate it from each operand with
spaces or tabs. The compact form appends `.contains` to the same scope and
takes `=` or `==`. All of these match the same four bytes.

```
tcp.payload contains "GET "
tcp.payload contains 47:45:54:20
tcp.payload.contains=47455420
```

| Scope | Searched bytes |
| --- | --- |
| `frame` | Captured frame including headers and link padding |
| `ipv4`, `ipv6` | Captured IP header and declared payload, clipped to available bytes |
| `tcp`, `udp` | Transport header and captured payload within the declared segment or datagram |
| `tcp.payload`, `udp.payload` | As above, starting after the header and options |
| `dns` | DNS message, excluding a TCP length prefix |

Literals contain 1–64 bytes. Use adjacent hex pairs, colon-separated hex
pairs or a case-sensitive quoted ASCII string with `\xHH` escapes for
arbitrary bytes. Quote a literal like `"ff"` to search for the two letters.
Plain `ff` selects the single byte 255. Absent spans never match. The
program precomputes Shift-And masks for up to two patterns. Each test
takes one pass at most, including overlapping matches. Boolean evaluation
visits all terms.

Transport and IP searches stay within the packet passed to the evaluator.
In `matches_dns`, only `dns contains` can span TCP segments. It uses the same
reconstructed message as DNS fields, including when several messages
complete in one packet. A search predicate emits no matching bytes.

## Comparing fields

Use a second field as the right operand. Both fields must have the same
type. Unsigned fields support `=`, `==`, `!=`, `<`, `<=`, `>` and `>=`.
Status, flag, IPv4, IPv6 and MAC fields support `=`, `==` and `!=`.
The [type checker](reference.omg) also supplies the `field_operators`
array in `inspect --filters`.

| Expression | Selection |
| --- | --- |
| `frame.captured < frame.length` | The capture contains fewer bytes than the original frame |
| `frame.number == flow.first` | First packet of a tracked conversation |
| `ipv6.src == ipv6.dst` | The complete 128-bit source and destination match |
| `count(dns.answer.ttl) > count(dns.qtype)` | More answer TTLs than observed question types |
| `max(dns.answer.ttl) > min(dns.answer.ttl)` | Answer TTLs differ |
| `frame.length >= tls.record.length` | A TLS event's completion frame is at least as long as the record payload |

Plain comparisons and `any` succeed on any matching pair. `all` requires
every pair to match. Write quantifiers on the left. Both operands must
produce a value even for `!=` and `all`. A missing field produces no
values, while counting it produces zero. For example, on a row with
TTLs 120 and 300, `dns.answer.ttl != dns.answer.ttl` succeeds because
120 differs from 300. Use `all dns.answer.ttl != dns.answer.ttl` to
require every pair to differ.

Use indexed fields, span coordinates and aggregates on either side.
Each operand reads from the same completion frame, flow or event that
would supply its value in a literal comparison. The expression inherits
flow tracking and protocol requirements from both operands. Distinct
event profiles cannot be compared. String, method and decimal epoch
comparisons, bit masks and set members retain their literal syntax.

## Repeated wire fields

Use an indexed field or aggregate to select an occurrence or summary.
A wire field is a name with a packet ID in the catalog. The operators
below apply to that one ID in a report. They cannot combine IDs or
operate on metadata, event fields or synthetic address aliases.

| Expression | Selection |
| --- | --- |
| `count(dns.answer.ttl)=0` | No observed TTL, including a packet without DNS |
| `min(dns.answer.ttl)>=60` | At least one TTL, all 60 or greater |
| `max(dns.answer.ttl) in {300..600}` | The largest TTL falls in this range |
| `all vlan.tci!=8` | At least one tag value and none equal to 8 |
| `any vlan.tci=8` | An explicit existential test, equivalent to `vlan.tci=8` |
| `dns.answer.ttl[1]@offset=96` | The second TTL starts at byte 96 |

Indices and `@offset`, `@length`, `@count` use the [projection](#projection)
syntax. An indexed field can stand alone to test presence. The count
forms require a comparison and include zero. Min and max require a
comparison and apply only to unsigned numeric fields. On an absent
field, min, max, any and all fail even for inequality. Quantifiers
require a comparison against the plain field. Use `all` with a single
comparison, as set membership expands to independent comparisons.
Nesting functions and selecting a coordinate inside a function are
unsupported. A count covers only retained evidence, which can be
incomplete on a truncated packet or a dissector limit.

## Frame metadata

`frame.*` values are display predicates. They have no packet byte spans or
projection IDs. The ordinary `matches` function supplies report metadata only.
Pass `|display|::matches_in(@program, @report, frame, @context)` for capture
metadata. Set `context.number` to the original one-based packet number and
`context.record` to the [record](../capture/pcap/record.omg) produced by
either capture reader. A zero number or non-packet record makes capture
metadata absent. Comparisons on absent values fail, including `!=`.

| Predicate | Value |
| --- | --- |
| `frame.length`, `frame.captured` | Original and captured byte counts from the report |
| `frame.truncated` | Captured byte count is smaller than original |
| `frame.dns_by_port` | DNS selected by port |
| `frame.status` | Dissector result, supporting presence and equality or inequality with `ok`, `short`, `invalid`, `unsupported`, `fragment` or `limit` |
| `frame.number` | Packet number before filtering |
| `frame.section`, `frame.interface` | Zero-based capture section and interface in that section |
| `frame.link_type` | Capture link type, including zero for NULL |
| `frame.offset` | File byte offset of the first packet byte |
| `frame.time_ticks`, `frame.resolution` | Timestamp and resolution code before applying the interface time offset, both absent for untimed records |
| `frame.time_epoch` | Exact Unix seconds after applying resolution and signed interface offset, absent for untimed records |

Boolean aliases `true` and `false` work on truncation and DNS dispatch.
A short protocol body may occur in a fully captured frame. To find these
cases use `frame.status=short && frame.truncated=false`.
Compare raw timestamp ticks only within a common interface clock.

Use `frame.time_epoch>=1.000123 && frame.time_epoch<2` for a half-open
window. This compares [signed decimal seconds](../capture/pcapng/README.md#decimal-epoch-seconds)
without rounding on either side. Use `in` for closed intervals and
individual times. A query can contain 16 timestamp literals, counting
each range as two. Bare presence requires a timed capture record.
Clock comparability remains the caller's responsibility. A shared
encoding does not synchronize separate observation clocks.

For reassembled IP packets set `context.reconstructed` and provide the
completion record. Number, section, interface and timestamp come from that
record. The bytes, lengths, status and DNS dispatch describe the completed
IP packet. Its link type is 101 (raw IP) and it has no single file offset.

## Count packet findings

[Diagnostic measures](diagnostics.omg) derive twenty unsigned counts from
the current frame's [evidence](../packet/expert.omg). They have no packet
byte spans. The metadata key carries a stable measure number. A catalog
position is local to the build and can change as new stream fields appear.

| Measure | Counts |
| --- | --- |
| `expert.count`, `expert.omitted` | Published findings and omitted findings |
| `expert.notes`, `expert.warnings`, `expert.errors` | Findings of each severity |
| `expert.truncated`, `expert.malformed`, `expert.unsupported`, `expert.fragment`, `expert.limit` | Capture and decode outcomes |
| `expert.checksum`, `expert.partial` | Mismatches and likely offload, counted separately |
| `expert.reset`, `expert.zero_window` | TCP reset and zero receive window |
| `expert.unreachable`, `expert.time_exceeded`, `expert.too_big`, `expert.parameter_problem` | ICMP reports across both IP families |
| `expert.dns_truncated`, `expert.dns_rcode_nonzero` | DNS truncation bit and nonzero low response code |

A clean frame has **zero** counts. Use `expert.errors>0` to test for an
error. Bare presence also matches zero. The counts describe the packet
that supplied the event in a stream query. They do not aggregate earlier
packets. A derived measure is evaluated only when requested.

## Projection

Compile a comma-separated field list with `projection.omg`'s `parse(bytes, tsv)`. A valid selection retains up to 16 columns in caller order. For JSON, an empty list selects all fields and an unknown single name selects none, preserving the original CLI behavior. Special display aliases do not introduce wire field IDs.

Tabular output requires at least one known field or frame or flow metadata
key. Wire columns use a packet ID. Integer metadata uses a nonempty
`detail.key` with an associated display catalog position. Exact epoch
time uses `detail.position == catalog.EPOCH` and
`display.time(context)`. `title` and `suffix` return canonical text. The optional `[N]` selects zero-based occurrence N, encoded internally
as N+1 so zero can represent all occurrences. `@offset`, `@length` and
`@count` select span or occurrence information. Counts apply to all
occurrences. Metadata has no wire coordinates.

Supply the same context to `display.metadata` and `display.matches_in`.
If either `Columns.flows` or `Program.flows` is true, track flows before
filtering and share the resulting observation. See [the inspector](../../tools/inspect/guides/filters.md#metadata-and-span-columns).

Explicit TSV columns `frame.bytes`, `tcp.payload` and `udp.payload` set
`Columns.bytes`. Use [contains.span](contains.omg) with the selected
`detail.byte_scope`, packet report and frame length to recover a checked
frame-relative range. A bare name in a predicate tests for nonempty
bytes. Only the [byte export view](../../tools/inspect/views/payloads.omg)
renders their contents. The catalog marks all three as sensitive.

`projection.frequency(name)` selects one integer column for a value
distribution. Wire occurrences, attributes, frame metadata, flows and
stream event scalars are available. It rejects sensitive strings and
exact signed epoch seconds. It sets `Columns.frequency` and clears
`Columns.tsv`. The application must check `Columns.valid` and scope
before collecting values.

### Numeric occurrences

[Projection](projection.omg) accepts at most four distinct unsigned
columns for `sums`, using the same indexed wire occurrences, offsets,
lengths and counts as TSV. An empty list selects regular interval
output. Reject address values, flags, methods, decimal times and text.
[The numeric reader](numbers.omg) collects up to 64 occurrences from the
selected event, metadata or wire report. For DNS over TCP, prefer
message fields when present and fall back to the completing packet.
Both value frequencies and [interval sums](../../tools/inspect/guides/intervals.md)
use this traversal. A missing field contributes no occurrence while
`@count` contributes zero.

## Single predicates

The narrower `predicate.omg` API operates on just the report.

Import `{network_query}/predicate.omg` as `query`. Parse the expression once with `|query|::parse(expression)`. A zero-initialized or rejected predicate has kind `Invalid` and matches nothing. Report this condition to the caller before examining packets. Use `|query|::all()` for an explicit unfiltered selection.

- `dns.answer.ttl` selects a packet with at least one answer TTL.
- `udp.src_port=53` selects a packet with at least one source port equal to 53.
- `vlan.tci=0` matches an observed zero. A missing VLAN field cannot satisfy this predicate.

`|query|::matches(predicate, @report)` checks every occurrence until a match. Both forms can match partial evidence. The packet status and any omissions are still relevant to interpretation. Apply projection only after testing the complete report.

Names are case-sensitive and must match a registered ID. Run `inspect --fields` to enumerate IDs and names. Decimal input accepts 1–20 ASCII digits, including leading zeros, in the unsigned 64-bit range. Whitespace, signs, overflow, other bases and additional operators are invalid. The name limit is 128 bytes.

Run `omega build --compare-tests --build-dir build/query analysis/query/build.omg` to exercise catalog round trips, malformed expressions, numeric boundaries, missing fields and repeated occurrences.

## Flags and masks

Display expressions also accept unsigned hexadecimal numbers with a
`0x` or `0X` prefix and 1–16 digits. A single `&` tests whether any bit of
a numeric mask is set in an occurrence. Use `&&` for logical conjunction.
Equality and inequality on named TCP flag bits, SACK permission, IPv4 DF and MF, IPv6 fragment M and IPv4
checksum validity accept lower-case `true` and `false` as aliases for
1 and 0. A bare flag still tests existence, including observed zero.

For example, `tcp.flags.syn=true && tcp.flags.ack=false && tcp.flags & 0xc0`
selects an opening SYN with ECE or CWR set. To require both flags, compare
each named bit. These extensions belong to the display compiler. The
single predicate API retains its decimal-only grammar.

## DNS selection

Compare any complete DNS question with `dns.qname=Example.test`
or select a zone and its descendants with `dns.qname_suffix=test`.
Both accept `=`, `==` and `!=`. A bare `dns.qname` checks for the
question. Missing names fail both equality and inequality. Literals use
the [hostname profile](../../protocols/dns/README.md) without a trailing
dot. A [service label](../../protocols/dns/wire.omg) may begin with
an underscore, as in `dns.qname=web._http._tcp.local`. Each comparison
requires a matching occurrence. For example, with two different questions,
one can satisfy equality and the other inequality. Up to four comparisons fit in one expression. Matching ignores
ASCII case and respects label boundaries, including when a captured
label contains a literal dot. No names are resolved or exported by a
predicate.

`dns.answer.aaaa=2001:db8::/32` combines high and low address fields
from the same answer. DNS flags accept `true` and `false`. A conjunction
such as `dns.answer.type=28 && dns.answer.ttl<60` can match different
records in one packet. Inspect the tree to associate values by answer.

For IN HTTPS and SVCB answers, `dns.svcb.target=example.test` matches
the wire target case-insensitively. Use `dns.svcb.target=.` for the root
label. The target remains distinct from the owner. `dns.svcb.alpn=h3`
matches an entire, case-sensitive protocol ID. ALPN literals accept 1–255
ASCII letters, digits, dots, slashes, underscores and hyphens. Both names
support bare presence, equality, inequality and `in`, sharing the four
literal slots above. Every comparison is existential across occurrences.
Use `! (dns.svcb.alpn=h3)` to exclude packets offering h3 even when h2
also occurs. `dns.svcb.ipv4_hint` and `dns.svcb.ipv6_hint` accept IP
addresses and prefixes independently of the A and AAAA predicates.

## Protocol presence and either endpoint

Bare layer names test whether the dissector entered that protocol.
They work on both flat and tree reports and accept no comparison.
Use `tcp && !vlan` for untagged TCP, or `dns && !dns.question` for
DNS candidates with no complete question. A dissector can enter a layer
on a partial header or by port heuristic. Layer presence makes no claim
about validity. Use `frame.status` and field predicates as needed.

Names follow the [layer catalog](../packet/layers.omg). They include
`frame`, `ethernet` (also `eth`), `vlan`, `arp`, `ipv4`, `ipv6`, `tcp`,
`udp`, `icmp`, `icmpv6`, `dhcp`, `dns`, `dns.question`, `dns.answer`,
`null`, `loop`, `sll`, `sll2`, `custom` and the supported IPv6 extension
names. For example, `ipv6.fragment` also selects atomic Fragment headers.

The display aliases `eth.addr`, `ipv4.addr`, `ipv6.addr`, `tcp.port`,
`udp.port`, `arp.mac` and `arp.ip` match either endpoint. They accept
the same literal forms as their constituent fields, including IP prefixes.
Every comparison requires at least one satisfying endpoint. To exclude
a port from both sides use `tcp && !(tcp.port=443)`. The expression
`tcp.port!=443` also matches a connection between port 443 and a
different port. Use the actual directional field names for projection.

## Conversation predicates

When `Program.flows` is true, supply `display.Context.first`, `reverse`
and `stream` from the frame's unfiltered
[conversation observation](../conversations/). Pass that context to
`matches_in`. A zero first packet means no tracked conversation.
Determine whether the observation was skipped or over budget before
evaluating. Over-budget packets have unknown identity and the CLI
excludes them even under negation.

| Name | Meaning |
| --- | --- |
| flow.first | First packet number for either transport, one-based |
| flow.reverse | Direction B to A is true, A to B is false |
| tcp.stream | TCP conversation number, zero-based |
| udp.stream | UDP conversation number, zero-based |

All four are absent on untracked frames. The stream for the other
transport is absent. Bare names test presence, including `flow.reverse`
for either direction. Use `flow.reverse=true` for replies from B. The
selector has no independent notion of request or response.

## Combining filters and testing membership

Lowercase `not`, `and` and `or` are aliases for `!`, `&&` and `||`,
respectively. Their precedence is unchanged. Use spaces around the words
or adjacent parentheses. DNS literals named `and`, `or` or `not` remain
valid hostname operands.

`name in {value, value, lower..upper}` tests whether an occurrence belongs
to a set. Spaces and tabs inside the braces are optional. Separate items
with commas. A member uses the same literal syntax as equality. Numeric,
IP address and MAC ranges are inclusive and ordered. Prefixes such as
`192.0.2.0/24` and `2001:db8::/32` are individual members and cannot be
range endpoints. Status names, flags, DNS question names and suffixes accept
individual values. Protocol presence and byte searches have no membership
operator. Empty sets, empty items and descending ranges fail compilation.

| Expression | Selection |
| --- | --- |
| `tcp.port in {80,443,8000..8099} and not tcp.flags.reset=true` | Either TCP endpoint is in the set and no reset flag is set |
| `ipv6.src in {::1,2001:db8::/32}` | Local or documentation prefix source |
| `dns.qname_suffix in {test,example} and frame.status in {ok,short}` | First complete question in either zone on a complete or shortened frame |
| `not (vlan.tci in {8,9})` | Neither value occurs, including frames without a tag |

Each range tests one occurrence. With VLAN TCIs 8 and 90,
`vlan.tci in {9..89}` is false, while `vlan.tci>=9 and vlan.tci<=89`
can match the two different tags. Missing fields never match a set.
Membership compiles to one comparison per item plus one OR for each
additional item. The existing 32-instruction and four-hostname limits
still apply, so a standalone numeric set can contain up to 16 items.

## Stream fields

The [web profile](../../tools/inspect/guides/web.md) accepts `web.*`
fields across both HTTP versions in one scan. These fields use the same
catalog and type checks as other profiles. Set `WEB` as the profile and
provide linked response text only when `web.request_in` is present.
For [completed transfer rows](../../tools/inspect/guides/web.md#compare-completed-transfers),
pass `WEB | WEB_TRANSFERS` to `supports`. The extra bit admits header and
body evidence, including exact elapsed times.
For [stream findings](../../tools/inspect/guides/diagnostics.md),
use `diagnostics(family)` as the available scope. For TLS this gives
`TLS | APPLICATION_EXPERT`. An independent decoder like Git can report
a terminal failure without a complete message and exposes only
`APPLICATION_EXPERT`. Fields 1792–1808 are numeric or flags.
The `stream.issue` value is a [stable code](../streams/diagnosis.omg)
independent of field ID or catalog position.
[WebSocket over HTTP/2](../../tools/inspect/guides/websocket2.md) uses
`WEBSOCKET2`, which also admits `WEBSOCKET` and `HTTP2` fields. Event
IDs 1856–1858 identify tunnel kind, enabling packet and reset code.

[Git v2](../../tools/inspect/guides/git.md) uses `GIT` for IDs 2112–2125.
[RESP2](../../tools/inspect/guides/resp.md) uses `RESP` for event IDs
2048–2064. Application field codes are local to the decoder. The
[adapter](../../tools/inspect/views/events/resp.omg) maps those codes
to the display catalog only after a complete validated message.

`observed.omg` defines optional values from a single completed stream
event. Supply them in `display.Context.observed` with the packet and
capture metadata for the event's final byte. Check `Program.scope` and
`Columns.scope` before execution. Both are `u16` values. Zero works
everywhere. The original fifteen low mask bits and their supported
combinations are unchanged. Values from 0x8000 through 0xfffe identify
independent application profiles, starting with RESP2. They require an
exact profile match. The value 0xffff records incompatible requirements.
It cannot be selected. Event names have no packet field ID,
occurrence index or frame-relative offset. A present false flag equals
zero. Absent values fail comparisons, including inequality.

HTTP method fields accept presence, equality, inequality and membership.
`http.request.method in {GET,HEAD}` selects two methods. Double quotes
around a token are optional. Only the names in the catalog are valid.
`other` groups unrecognized tokens. HTTP and TLS fields require different
dissectors. A combined expression retains both scope bits so a single
profile can reject the mismatch before reading input.

Check `observed.supports(profile, observed.combine(columns.scope, program.scope))`
before execution. Callers that combine arbitrary scopes with bitwise OR
should switch to `observed.combine`. OR can turn two unrelated requirements
into the ID of a third decoder. Checking each scope independently with
`supports` is also valid. Existing callers that only use the original
low masks can continue to combine those masks with OR.

The `proxy` profile accepts both `proxy.*` and `tls.*` fields
on one row. For example, `proxy.target_port=443 && tls.handshake.type=1`
matches a visible ClientHello after a successful CONNECT to port 443.
Direct TLS has no proxy metadata, so its profile rejects that query.
Use `tls.time>=0.005` to select a [first server reaction](../../tools/inspect/guides/events.md#time-the-first-tls-response)
at least five milliseconds after the completed ClientHello. Both
direct TLS and CONNECT support this query.
Use `tls.alert_message.fatal=true` for visible fatal alerts. A zero
description means close_notify. An absent description can indicate
a protected control record. Check `tls.control.status` for details.
Use `tls.handshake.certificate_count>1` to find framed multi-entry lists
on either profile. The [TLS guide](../../tools/inspect/guides/events.md#query-tls-across-conversations)
describes lengths, completion boundaries and limits.

Use `http2.time>=0.005` for final response headers at least five
milliseconds after their request, or `http2.complete=true` for the frame
that ended a matched response. The [stream timing guide](../../tools/inspect/guides/events.md#follow-concurrent-http2-responses)
explains split headers, trailers, resets and missing clocks.

The `tcp` profile supplies one observation per segment, including
ACK-only packets. `tcp.window` is a packet field. `tcp.window_size`
requires TCP state. A positive flag such as `tcp.analysis.zero_window`
is absent unless observed. The [TCP guide](../../tools/inspect/guides/tcp.md#tcp-segments-across-conversations)
shows how packet and segment fields compose.

Use `tcp.analysis.keep_alive_ack && tcp.analysis.keep_alive_candidates>1`
to find replies that could match several [idle probes](../../tools/inspect/guides/tcp.md#inspect-keepalives).
A unique link with comparable clocks also supports a duration query such
as `tcp.analysis.keep_alive_delay<0.001`.

Use `tcp.analysis.repeated_bytes>0` to find payload positions captured
again, or `tcp.analysis.filled_bytes>0` for positions filling earlier
holes. A single packet can match both. Include
`|| tcp.analysis.coverage_unknown` to retain observations missing
[coverage counts](../../tools/inspect/guides/tcp.md#payload-coverage).

### Response durations

`http.time` and `dns.time` compare the elapsed seconds between paired
message completion packets. Both use exact decimal seconds, including
binary capture fractions smaller than a nanosecond. For example,
`http.time >= 0.05` selects responses taking at least 50 ms, and
`dns.time in {0.01..0.05,1}` includes both interval boundaries.
Absent times fail all comparisons. The [duration reader](display.omg)
uses the completion packet's resolution and excludes its UTC offset.
Duration and epoch literals share the 16-entry time pool.

Use `tcp.time_relative` and `tcp.time_delta` to compare seconds since
the first and previous TCP segment in a conversation. The unsigned
`tcp.time_relative_ticks` and `tcp.time_delta_ticks` retain the file's
units and support value counts within one resolution.
`tcp.analysis.timestamp_delta` is an unsigned sender-counter increment
with no assumed tick rate.

The same comparison rules apply to `tcp.analysis.ack_rtt`, the interval
from a retained TCP boundary to its cumulative ACK. Use
`tcp.analysis.ack_rtt_ticks` for the raw tick count.

Use TSV to preserve the decimal representation. Use `http.time_ticks`
or `dns.time_ticks` for unsigned frequency counts within a single
resolution. The [available filters](../../tools/inspect/guides/filters.md)
identify decimal durations as `duration_seconds`.

## DNS messages over TCP

Use `display.matches_dns` with the completion packet, its context, and an
independent `packet.inspect_dns` report with the corresponding message
bytes. Frame, IP and transport searches and metadata refer to the completion
frame. DNS byte, question and service binding predicates use the message. Protocol
presence and wire field predicates see both reports. Set derived
`dns.tcp.*` fields and `dns.response_to` in the DNS event scope. Existing
wire predicates such as `dns.id` still work without this scope for UDP.

## Sensitive string predicates

Use `display.matches_strings` to bind the current event's Host or SNI
and path. Supply an empty slice for a missing value. Bare names test
presence. Equality and inequality compare the complete value. Missing
fields fail either comparison. Host and SNI fold ASCII letters. Paths
compare exact bytes, including percent escapes.

For HTTP/1.1, supply the current request values on request rows and
the linked request values on response rows. `event_schema.visible`
keeps `http.host` and `http.request.uri.path` off response rows. The
response-only fields `http.response.request_host` and
`http.response.request_path` require both `http.response` and
`http.request_in`. Keep their bytes outside `Fields`. See the
[opt-in matching example](../../tools/inspect/guides/events.md#match-responses-by-request-host-and-path).

Use double quotes to include logical operators or parentheses, for example
`http.request.uri.path=="/p(x)&&q"`. Write a byte as `\xHH` with two
hexadecimal digits. Use this form for quotes and backslashes. Empty
literals, unmatched quotes, invalid escapes, ranges and membership sets
are rejected. Multiple comparisons can be joined with `or`. String
literals share a 1024-byte pool within the expression budget.

For a partial match, put `contains`, `startswith` or `endswith` between
the field and a quoted string. Separate them with spaces or tabs.
All sensitive string fields support these operators. The same
case rules apply as for equality. For instance, `http.host endswith ".test"`
matches `EXAMPLE.TEST` but excludes `example.test:443`. An absent value
never matches. A prefix or suffix can cover the entire field.

The expression shares two search patterns between decoded strings and
[byte searches](#byte-searches). Each pattern holds 1–64 decoded bytes.
The compiler sets both ASCII letter masks for folded fields. A search
uses only the selected decoded value. It cannot span separate events.

HTTP/2 has its own scope. `http2.headers.method` and
`http2.response.request_method` accept the same case-sensitive symbols
as HTTP/1.1. The latter follows a linked response frame, including
cancellation. `http2.response.status` is an integer for the linked
final status. For explicit headers,
`http2.headers.authority` uses ASCII folding and `http2.headers.path`
uses byte equality with queries and fragments excluded. For a linked
frame carrying `http2.request_in`, supply the original request values
to match `http2.response.request_authority` and
`http2.response.request_path` instead. All four string columns require
explicit TSV selection.

MQTT uses the exact-byte argument of `matches_strings` for the topic or
first filter. For example, `mqtt.topic="local/+"` matches those seven
bytes literally. This comparison performs no MQTT wildcard expansion.
Use `supports` with profile `MQTT5` to allow both the shared MQTT fields
and [level 5 properties](../../tools/inspect/guides/events.md#query-mqtt-5).
The producer must supply the resolved topic for an alias-only PUBLISH.
If unavailable, pass an empty slice. The numeric `mqtt.topic_len` always
reports the length on the wire.

For server-sent events use [display.matches_event](display.omg) to
supply three borrowed strings in order. They are the event type
(`sse.event`), current ID (`sse.id`) and dispatched data (`sse.data`).
Call it before advancing the parser. All three compare case-sensitive
bytes. Join data lines with one LF. For example, `sse.data=left\x0aright`
selects the corresponding two-line event. Empty values fail presence and
both comparisons. Use `sse.id_length=0` or `sse.data_length=0` to select
them. The [numeric observation arrays](observed.omg) never store the data string.

Use `observed.resolve` and `observed.profile` to translate between
profile names and their individual scope bits.

The `websocket` profile exposes only numeric fields and flags. Use
`websocket.opcode` for wire opcodes, including continuation zero, and
`websocket.message.opcode` for the initial data opcode. For example,
`websocket.message.complete=true && websocket.message.length>=1024`
selects final frames of messages containing at least 1024 payload bytes.
