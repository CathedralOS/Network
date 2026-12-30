# Connect Cathedral Chat to a datagram channel

The [client](client.omg) adapts one [Chat conversation](https://github.com/CathedralOS/Cathedral/blob/6fc011b44ab36de69e11712d486684b43dc1a948/source/distribution/applications/chat/app/conversation.omg)
to a [connected UDP socket](../streams/datagram.omg). Import this package
as `network_chat`, Chat's model as `cathedral_chat` and the socket client
as `cathedral_streams`. See the [application Build](../../../examples/streams/chat/process/build.omg)
and the [two-task conversation](../../../examples/streams/chat/).
For independent providers and no Linux relay, see the [paired
guests](../../../examples/streams/guests/).

1. Get a private channel at launch. Keep its two handles exclusive.
   Open one `datagram.Socket` with the kernel gate, channel and a finite
   deadline in kernel ticks. The provider selects the peer and the grant.
2. Apply keystrokes with `conversation.edit`. The model keeps a 34-byte
   printable ASCII draft and eight recent lines.
3. Call `client.submit` once. It returns the socket status. Only an
   `OK` for exactly the draft length commits a local line and clears the
   draft. `Invalid` covers an empty draft or an inconsistent count.
   On `Denied` the app may edit a draft that exceeds the remaining byte
   limit. On `WouldBlock` it may wait for credit. A transport failure can
   leave delivery uncertain, so the adapter never retries automatically.
4. Call `client.receive_when_ready` for one message. `Delivery.status`
   reports the socket operation. With `OK`, `Delivery.appended` indicates
   whether Chat accepted the line. An empty, nonprintable or overlong
   message is consumed without changing history. Messages larger than
   the IPC payload limit are handled by the socket's `TooLarge` rule.
   A deferred receive may return `WouldBlock` when the short wait ends.
   The caller chooses a bounded retry policy under the original deadline.
5. Close the socket on each terminal path. A later session requires a
   fresh channel or another opening authorized by its provider.

Acceptance means local admission. UDP can lose, reorder or duplicate
messages. This adapter adds no identity check for a remote user, replay
defense, persistence or encryption. Private IPC authenticates the local
channel holder. The [isolated guest](../../../examples/streams/chat/)
uses synthetic text and a fixed Linux relay.

From the Network root with Cathedral `6fc011b4` as a sibling, run

```sh
omega build --compare-tests --build-dir build/chat integrations/cathedral/chat/build.omg
make -f integrations/cathedral/distribution.mk check CHAT=1
```

The first check exercises the state changes on denied, incomplete,
blocked, malformed and successful operations. The second runs the same
tests on the committed export and builds the device-free entry point.
