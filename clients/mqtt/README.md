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

## Resume an interrupted connection

[reconnect.omg](reconnect.omg) is a separate, opt-in client. It holds a
session across multiple ordered connections in the same process. Use
the [loopback example](../../tests/mqtt/recovery.omg) to trace two
interruptions of one QoS 2 transfer.

1. Give a fresh Link to `reconnect.start` with the same arguments as
   `session.start5`, adding an expiry in seconds before the output
   buffer. Use zero inbound bytes to select MQTT 3.1.1, or 5–1048576 for
   MQTT 5. The client ID must be nonempty and at most 256 bytes. Keep
   the Link private. Only use reconnect operations on it.
2. Authorize and authenticate the broker on **each** connection. The
   generation must uniquely bind that broker, identity, permissions
   and topic filters. A different broker always needs a new grant and
   link. Use an exclusive client ID. A competing client using the same
   ID can cause disconnection or replace broker state.
3. During `Online` use `subscribe`, `publish`, `poll` and `receive`
   with the same application obligations as above. The publication
   packet limit is 16384 bytes including framing. Supply that much
   scratch space for retransmission. A smaller output buffer can
   produce Space. Retry with the same input.
4. After a transport failure immediately close the flow, discard its
   input and call `lost`. On Ready the link is Offline. The caller owns
   backoff, time and every new transport. On a replacement connection
   call `reconnect`, transmit CONNECT, then feed the reply to `receive`.
   The old transport's pending ACK, ping and release timers are replaced
   on successful restoration. Check `poll` during establishment and
   while offline. An expired handshake is terminal.
5. Check `event.write` **on the CONNACK turn**. Session Present must
   confirm restoration. A missing session, changed grant, expired
   deadline or uncertain subscription change terminates recovery.
   Check the event status and Link stage. Close the flow on failure.

| Last known state | Action after broker confirmation |
| --- | --- |
| QoS 0 or already completed | Send nothing |
| Waiting for PUBACK or PUBREC | Retransmit the saved PUBLISH with DUP and the same identifier |
| Waiting for PUBCOMP | Send PUBREL with its original fixed flags |
| Incoming QoS 2 awaiting PUBREL | Preserve the accepted identifier and suppress duplicate delivery |

The local recovery budget is 1–86400 seconds per interruption, with up
to eight replacement CONNECTs. Losing a replacement connection during
the handshake never extends the budget. MQTT 3.1.1 starts with Clean
Session clear and requires the first CONNACK to have no prior state.
Its expiry is local only. MQTT 5 starts clean and advertises the expiry
on each CONNECT. It rejects broker expiry overrides and checks new
packet and QoS limits before replay.

`cancel` and a successful `disconnect` end local use of the Link.
The broker may retain a session. Use the broker's administrative
retirement policy before reusing an ID. Credential negotiation and automatic dialing are outside this client. A crash, a failed write,
or accepting application data without committing it can leave the
outcome unknown. QoS 1 can deliver duplicates.

## Replace an offline worker

Use [checkpoint.omg](checkpoint.omg) when an application intentionally
hands an offline Link to another process on the same monotonic clock.
The operation covers a stopped worker with a known protocol state.
An unexpected crash during a write can still leave the outcome unknown.

- On `Offline`, call `save` with the current generation, a new nonzero
  checkpoint serial, monotonic milliseconds and up to 18754 bytes of
  private storage. Zero rejects the handoff. Write only the returned
  prefix. The snapshot contains the client ID, both filters and possibly
  a plaintext message. Protect it as strictly as the live connection.
- The application owns atomic storage, authentication, confidentiality
  and exclusive use. Retire the previous owner before starting a new
  worker. Obtain the current serial from an independent, rollback-safe
  authority. Claim it exactly once. Discard the record on revocation or
  a clock reset. Do not accept a policy or serial from the record itself.
- Call `restore` on a fresh Link with the trusted Policy, current
  monotonic time and the approved client ID and filters. Failures leave
  the destination untouched. Success restores **Offline**. Independently
  authorize the next connection and use `reconnect` as above. There is
  no replay before a confirming CONNACK.
- All grant values, filters and version limits must still match. A
  pending publication must parse as a single non-retained packet on
  the approved topic, with the right ID and QoS and no properties.
  A pending inbound exchange requires a current QoS 2 subscription.
  Neither the recovery deadline nor the retry count resets.

The versioned MQC1 format uses network byte order. The Policy field
numbers describe the consumer schema independently of this byte layout.

| Byte offsets | Contents |
| --- | --- |
| 0–3 | ASCII MQC1 |
| 4–35 | Four u64 values for epoch, serial, saved time and absolute deadline |
| 36–49 | Keepalive seconds (u16), expiry seconds, timeout milliseconds and inbound packet limit (three u32 values) |
| 50–57 | Retry count and awaited MQTT reply type (u8), outgoing and incoming IDs (u16), subscription flag and granted QoS (u8) |
| 58–65 | Four u16 lengths for client ID, input filter, output filter and original publication |
| 66 onward | Exactly those four byte ranges in order, with no trailing bytes |

See the [worker](../../tests/mqtt/worker.omg) and
[process test](../../tests/mqtt/handoff.mk). For each MQTT version,
three processes hand off the two interrupted exchanges through private
files. A separate negative run supplies the first record where the
second serial is required. This is a local fixture with fixed serials.
Production storage and ownership transfer belong to the host.

## Verification

Run `make check-clients/mqtt` for deterministic duplicate delivery, timeout,
short output, cancellation, rejection and crossed exchange tests. With
Mosquitto 2 and mosquitto-clients installed, run
`make -f tests/mqtt/Makefile` as an ordinary user. The
[caller](../../tests/mqtt/main.omg) uses one loopback TCP flow per version, three-byte
reads and bounded partial writes. Mosquitto on 127.0.0.1 port 19883
echoes each message to the subscribing publisher. An independent subscriber
also checks all six ordinary payloads and their QoS levels. Then the caller checks a
ping, an unsubscribe and a clean disconnect. The broker is anonymous,
temporary and loopback-only. In-process and cross-process tests interrupt each
protocol before the first PUBLISH write and after PUBREC. Broker logs
verify two confirmed resumptions per client, one duplicate-marked
PUBLISH and one PUBREL. The witness receives each recovered payload
once. Use an isolated network namespace on shared
hosts.
