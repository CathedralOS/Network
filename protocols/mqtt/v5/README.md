# MQTT 5

Call [read](packet.omg) on a prefix from one direction. Choose the
version from the connection, never the shape of a PUBLISH payload.
Check `packet.view.status`. Only Complete makes the packet usable.
Advance by exactly `view.extent`. A Short result needs more bytes.
An incomplete property **inside a complete packet** is Invalid.
Use [the original API](../README.md) on a 3.1.1 connection.

| Question | Starting point |
| --- | --- |
| Where are the topic and application bytes? | [Packet](packet.omg) fills the same numbered [View](../wire.omg) used for level 4. For PUBLISH use `name_start..name_end` and `payload..extent`. An empty topic requires per-direction alias resolution. |
| Which properties were sent? | [Properties](properties.omg) checks allowed packet types, duplicates, ranges, UTF-8 and lengths. Use `has`, `first` or iterate `values[..count]` in wire order. Check CONNECT Will properties separately in `packet.will`. |
| Is a reason legal? | [Reason codes](reason.omg) checks each entry. For SUBACK and UNSUBACK the first reason is in `view.code`, the list starts at `view.payload` and has `view.count` bytes. |
| How do I write a client request? | [Writers](write.omg) preflight separate input and output. Zero bytes means refusal. CONNECT advertises one outstanding incoming delivery and the given receive packet limit. Use a nonempty client ID. SUBSCRIBE and UNSUBSCRIBE write one filter. PUBLISH accepts a complete property block with its length or an empty slice. It refuses server subscription IDs and topic aliases. Use [control](../encode.omg) for a successful PUBACK, PUBREC, PUBREL, PUBCOMP, ping or normal disconnect. |

All spans are relative to the start of this packet. A property range
includes its identifier and any inner length. `number` is the unsigned
value for numeric properties. For variable data, keep the original bytes
only as long as needed. Authentication Data, Correlation Data, User
Properties and other values can be sensitive. No text is normalized.

The [OASIS specification](https://docs.oasis-open.org/mqtt/mqtt/v5.0/os/mqtt-v5.0-os.html)
distinguishes packet syntax from connection state. This reader accepts
all 15 control packet types. It checks syntax in isolation. It does not
resolve aliases, authenticate, infer a sender, enforce negotiated limits
or validate the content of application bytes against Payload Format
Indicator. Direction-specific checks such as an unsolicited Subscription
Identifier belong to the client. The reader requires Clean Start for an
empty ID. It accepts at most 1 MiB per packet, 16 filters or reason codes
and 32 properties per list. Capacity exhaustion reports Limit.

Run `make check-protocols/mqtt` for [both engines](tests.omg), including
72 independent packet examples, prefix splits, concatenation and writer
checks.

Use `write.opening` for an explicit Clean Start flag and Session Expiry
Interval in seconds. Zero omits the property. The original `connect`
entry keeps its clean start and zero lifetime.
