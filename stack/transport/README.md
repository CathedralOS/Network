# Standalone routed UDP and TCP

The `network_transport` package takes complete Ethernet frames and caller
time in monotonic milliseconds. It runs in memory with just Network and
Omega. Choose the link and scope, supply approved peers, and provide
frame input, output, timers and authorization at the edge. Nothing in
this package opens a socket or accesses a device.

| Start here | Operation |
| --- | --- |
| [frame.omg](frame.omg) | Store a frame of up to 1514 bytes, including the Ethernet header and excluding FCS |
| [datagram.omg](datagram.omg) | Encode or check one UDP datagram with explicit IP, MAC and port pairs |
| [routed.omg](routed.omg) | Share routes and next-hop resolution across authorized channels. Send and receive routed UDP |
| [stream.omg](stream.omg) | Open, poll, read, write and close a TCP stream on a fixed tuple |
| [tests.omg](tests.omg) | Set up a route and complete a shared ARP or IPv6 neighbor lookup across TCP and UDP |

For concurrent users with separate budgets, see [the socket service](../sockets/).

## A provider's event loop

1. Own one `routed.Context` for a policy domain. Install approved
   [routes](../routing/) and use a `Binding` with a local
   [link](../neighbor/), peer IP, nonzero ports and optional absolute
   expiry. A zero expiry disables that timer. The scope is trusted
   metadata. Reject directed broadcasts and use a separate context
   wherever permissions differ.
2. For UDP, `bind` a new `Channel`, then `send` with the payload.
   Only `Sent` consumes it. For TCP, `open` a new `Stream` and provide
   a fresh initial sequence, active or passive mode and SACK preference.
   Passive mode requires a known remote port. Poll immediately, even
   before a passive handshake. Recheck grants and deadlines before
   every operation.
3. Transmit exactly the first `frame.size` bytes once. Zero means no frame.
   After `Resolve`, keep the UDP payload pending. Wait for a response or
   the supplied deadline. After `Probe`, retry immediately to use the
   cached address. If output fails after `Sent`, count it as loss.
   Handle missing routes and failed resolution within an outer deadline.
4. With a matching scope, pass inbound frames to `routed.input` or
   `stream.input`. Confirmation of a pending neighbor lookup is shared
   by the context. Pass a reachable interval of 1–3600000 ms.
   `Delivered` gives the only usable UDP range, including a possible
   empty datagram. TCP `Accepted` can acknowledge data with no new
   readable bytes. The host separately answers ARP and NDP requests
   for assigned addresses using [frames.answer](../neighbor/frames.omg).
5. TCP reads and writes return the accepted byte count. Retry short
   writes after acknowledgment. Drain reads until empty and check
   `connection.incoming.closed` for EOF. Queue FIN with `close`.
   Continue polling after input, application work, path changes, every
   emitted frame and at each nonzero deadline through TIME-WAIT.
   Release with `discard` after closure or immediately on cancellation
   or revocation. UDP uses `unbind`. Retire neighbor entries on link
   revocation.
6. To interrupt an authorized TCP stream, `abort` discards its state
   immediately. Emit a nonempty result once on the bound link. Only an
   Open or CloseWait connection with a current route and usable neighbor
   can emit a reset. No retries or solicitation are scheduled.

The untagged Ethernet profile admits fixed-header IPv4 and IPv6 packets,
no fragments or extension headers, positive hop counts and valid transport
checksums. Each channel has its own [path MTU](../pmtu/) history. The
[windowed TCP endpoint](../endpoints/tcp_window/) owns its send and
receive rings, congestion and retransmission behavior. The
[Cathedral adapter](../../integrations/cathedral/) uses these same
operations with the OS frame type.

Run `make check-stack/transport` for the standalone tests. With a sibling
Cathedral checkout, `make check-integrations/cathedral` adds bidirectional
streams, loss, expiry, PMTU, multiple listeners and grant-scoped exchange
tests through the adapter.
