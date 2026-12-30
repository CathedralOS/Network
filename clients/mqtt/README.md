# MQTT 3.1.1 and MQTT 5 client

[session.omg](session.omg) drives one clean session on an ordered byte stream.
The application supplies an approved broker connection, a nonzero grant
generation, monotonic milliseconds, and disjoint input and output buffers.
For a dedicated TLS endpoint use the [hosted broker client](../../hosted/mqtt/).
The transport-independent example below uses plain loopback.
For two device-free clients using a shared network provider under
pressure, follow the [Cathedral guest](../../examples/streams/mqtt/).

1. Zero-initialize a fresh Session per connection. Call `start` with client
   ID, keep-alive seconds, timeout (1 to 3,600,000 ms) and independent
   inbound and outbound topic filters of at most 1,024 bytes each. Empty
   filters deny that direction. A changed generation or a clock regression
   cancels the session. Handle external revocation promptly with `cancel`.
2. Write exactly `event.write` bytes on `Write`, completing partial writes
   before requesting more output. On transport failure, EOF or inability
   to commit delivery, cancel and close. The state machine assumes immediate
   handoff and cannot retract a write.
3. Feed one direction of broker bytes to `receive` in order. Advance by
   `consumed` and process any suffix. For `Short` retain the prefix. For
   `Space` enlarge the output and retry with identical input. Leave four
   bytes free for replies. The wire limit is 1 MiB per packet. An oversized
   outbound command cannot be retried with a bigger buffer beyond this limit.
4. Take custody only when `deliver` is set. The byte ranges belong to the
   current input prefix. Inspect `packet.name_start..packet.name_end` and
   `packet.payload..packet.extent`. QoS 1 can repeat. For QoS 2 take custody
   at PUBLISH before sending PUBREC, suppress repeated delivery until
   PUBREL and answer duplicate PUBREL with PUBCOMP. There is no durable
   state across disconnects.
5. In Active, `subscribe` installs or removes the approved filter. An
   authorized matching delivery may precede SUBACK. `publish` supports
   QoS 0, 1 and 2. Use ID zero for QoS 0 and a nonzero ID for other
   requests. Wait for `pending == 0` before the next command. An independent
   inbound QoS 2 exchange may use the same ID. A second simultaneous
   inbound QoS 2 exchange exceeds capacity and closes this session.
6. Call `poll` before the earliest pending deadline or `ping_at` (half the
   keep-alive interval). It can generate a PINGREQ while waiting for an ACK.
   Bound blocking I/O independently. Repeated acknowledgements do not
   extend the exchange deadline. `disconnect` emits a final packet once
   pending exchanges drain. Close the transport on Closed.

Denied leaves a command unsent. Rejected reports an unsuccessful SUBACK
or CONNACK. Check the phase before continuing. Failed, TimedOut, Capacity
and Cancelled are terminal. This profile omits authentication fields, Will,
retained writes, persistent sessions and reconnects.

## MQTT 5

Call `start5` instead of `start`. Before the output buffer, pass the
largest incoming packet the caller can retain, including its fixed header
(5–1,048,576 bytes). Keep space for a five-byte reply. The caller chooses
one version for the connection. The session never attempts fallback.
Continue with the same subscribe, publish, receive, poll and disconnect
operations. [The wire reader](../../protocols/mqtt/v5/) exposes raw
properties for applications inspecting the same input.

[Negotiation](level5.omg) advertises a Receive Maximum of one, no topic
aliases and a clean start. It applies the broker's Maximum QoS to outbound
publications, checks packet size including the variable-length prefix,
and refuses wildcard subscriptions if the broker disabled them. A Server
Keep Alive of zero disables scheduled pings. An explicit probe still
works. Shared subscriptions, enhanced authentication, topic aliases,
unsolicited subscription IDs and persistent session state are excluded.

A failed PUBREC ends the pending publish without sending PUBREL. A failed
UNSUBACK leaves the subscription active. An unknown incoming PUBREL gets
PUBCOMP with reason 146 when it fits. Check `event.packet.code` on
Rejected, including a peer DISCONNECT, which closes the session.
A packet over the receive limit closes it as soon as the length is known.
Check `event.write` before sending. The application remains responsible
for transport completion and revocation.

## Verification

Run `make check-clients/mqtt` for deterministic duplicate delivery, timeout,
short output, cancellation, rejection and crossed exchange tests. With
Mosquitto 2 and mosquitto-clients installed, run
`make -f tests/mqtt/Makefile` as an ordinary user. The
[caller](../../tests/mqtt/main.omg) uses one loopback TCP flow per version, three-byte
reads and bounded partial writes. Mosquitto on 127.0.0.1 port 19883
echoes each message to the subscribing publisher. An independent subscriber
also checks all six payloads and their QoS levels. Then the caller checks a
ping, an unsubscribe and a clean disconnect. The broker is anonymous,
temporary and loopback-only. Use an isolated network namespace on shared
hosts.
