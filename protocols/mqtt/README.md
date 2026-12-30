# MQTT 3.1.1

For level 5, use the [MQTT 5 reader and client writers](v5/).

Import `{network_mqtt}/wire.omg` and call `read` on a contiguous prefix of
one direction of a stream. Check `status` before using fields. On `Complete`
advance by exactly `extent`. On `Short` keep the prefix, append bytes and
retry. The extent is available once the Remaining Length is complete.
`Invalid` covers malformed packets including nonminimal lengths in this
strict profile. `Limit` reports a packet above 1 MiB including its header
or over 16 filters or return codes. `Unsupported` includes protocol levels
other than 4. After observing an unsupported CONNECT, do not apply the
3.1.1 parser to the rest of that conversation.

The view covers all 14 packet types. Offsets are zero-based with exclusive
ends. The name is a client ID, publication topic or first filter. For
PUBLISH the application bytes run from `payload` to `extent`. For lists,
`payload` starts the list, `count` gives its size and the name, QoS or
return code describes the first entry. CONNECT checks Will and credential
lengths without exposing password fields. Treat input and identifiers as
sensitive. A valid packet alone says nothing about message order or grants.

Use [topic.omg](topic.omg) for case-sensitive Topic Filter matching, including
empty levels and the leading dollar rule. Use [encode.omg](encode.omg)
to write a clean-session CONNECT with a nonempty ID, one-filter subscriptions,
PUBLISH at QoS 0–2 or acknowledgement and keepalive controls. Zero bytes
indicates refusal. Use distinct input and output storage. The writer does
not emit credentials, Will, persistent sessions or MQTT 5 properties.

Run `make check-protocols/mqtt check-protocols/websocket`. Both packages
share the incremental RFC 3629 validator in core/internet. See
[MQTT 3.1.1](https://docs.oasis-open.org/mqtt/mqtt/v3.1.1/os/mqtt-v3.1.1-os.html)
sections 1.5, 2, 3 and 4.7.

Use `encode.opening` to explicitly choose the Clean Session flag.
The [reconnecting client](../../clients/mqtt/#resume-an-interrupted-connection)
checks Session Present against the expected state.
