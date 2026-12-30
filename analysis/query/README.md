# Selecting packets

The pure `network_query` package evaluates a single existence or equality predicate over the fields already observed in a [packet report](../packet/inspect.omg). No packet bytes or host calls are involved.

Import `{network_query}/predicate.omg` as `query`. Parse the expression once with `|query|::parse(expression)`. A zero-initialized or rejected predicate has kind `Invalid` and matches nothing. Report this condition to the caller before examining packets. Use `|query|::all()` for an explicit unfiltered selection.

- `dns.answer.ttl` selects a packet with at least one answer TTL.
- `udp.src_port=53` selects a packet with at least one source port equal to 53.
- `vlan.tci=0` matches an observed zero. A missing VLAN field cannot satisfy this predicate.

`|query|::matches(predicate, @report)` checks every occurrence until a match. Both forms can match partial evidence. The packet status and any omissions are still relevant to interpretation. Apply projection only after testing the complete report.

Names are case-sensitive and must match a registered ID. Run `inspect --fields` to enumerate IDs and names. Decimal input accepts 1–20 ASCII digits, including leading zeros, in the unsigned 64-bit range. Whitespace, signs, overflow, other bases and additional operators are invalid. The name limit is 128 bytes.

Run `omega build --compare-tests --build-dir build/query analysis/query/build.omg` to exercise catalog round trips, malformed expressions, numeric boundaries, missing fields and repeated occurrences.
