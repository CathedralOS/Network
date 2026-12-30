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
| [gateways.omg](gateways.omg) | Optionally choose a second pinned IPv6 default router after failed neighbor discovery |
| [stream.omg](stream.omg) | Open, poll, read, write and close a TCP stream on a fixed tuple |
| [tests.omg](tests.omg) | Set up a route and complete a shared ARP or IPv6 neighbor lookup across TCP and UDP |

For concurrent users with separate budgets, see [the socket service](../sockets/).

Raw datagram encoding uses a TTL or hop limit of 64 by default.
`encode_with_ttl` and `encode6_with_hop_limit` accept an explicit
nonzero value, as needed by [one-shot local DNS](../../examples/streams/mqtt/discovery.md).
These frame writers do not change the routed socket policy. The provider
must approve both endpoints and any link group before transmitting.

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
   To select the [route MSS](../endpoints/tcp_window/#size-segments-to-a-verified-path)
   call `stream.enable_path_mss(context, stream, now)` once before
   the first SYN. Check for a false result on an inactive binding,
   missing route or late call. Polling rechecks the path and can lower
   the sender's limit, including after a route replacement.
   To negotiate [timestamps](../endpoints/tcp_window/#negotiate-tcp-timestamps),
   call `stream.enable_timestamps(stream, first, now)` before the first
   SYN in either direction. Choose a fresh origin per stream.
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

For short TCP writes, `stream.enable_early_retransmit(stream, now)`
opts into [early SACK recovery](../endpoints/tcp_window/#recover-a-short-flight)
on an established stream with no queued data. Keep polling at the
returned deadlines. A route or binding expiry still takes precedence.

Call `stream.enable_tail_probe(stream, now)` once under the same
conditions for the [last-segment timer](../endpoints/tcp_window/#probe-the-last-data-segment).
It requires a fresh RTT sample. A `tail_probe` event repeats existing
data and leaves the ordinary retransmission deadline intact.

For TCP streams, `stream.set_keepalive(stream, policy, now)` can
enable [idle probes](../endpoints/tcp_window/#probe-an-idle-connection)
after the provider admits a stream. The normal `poll` result includes
the next effective deadline and marks a sent idle probe with
`keepalive`. Route and binding expiry still apply.

## Two IPv6 default routers

The [Linux test](../../tests/tcp_linux/silent.md) keeps one stream
through missed neighbor probes or terminates it when neither router
answers. To use the same policy, call
`routed.enable_failover` once on the fresh context before opening channels.
Supply a [Pair](gateways.omg) with the full local link, two distinct
default route IDs, their respective link-local IPv6 and unicast MAC
addresses, and a hold interval of 5000–3600000 ms. Invalid settings and
a second call return false. Start a new context when the assignment or
approved pair changes. A zero-initialized context still fails on the
first exhausted neighbor lookup.

1. Install the authorized routes normally. For
   [SLAAC lifetimes](../configuration/#continuous-ipv6-lifetimes), the
   default IDs are the policy base plus two and four. Keep updating
   routes and invalidating withdrawn neighbors. A router advertisement
   alone does not confirm a neighbor probe.
2. When resolution or unicast probing of the primary fails after three
   attempts, [check both routes](../routing/) again. Only a live, directly
   reachable secondary that independently wins without the primary can
   replace it. Discard any old secondary mapping and resolve it afresh.
   Ignore replies with an unapproved Ethernet source. Matching addresses
   do not authenticate a router.
3. The switching poll returns `Waiting` with a one-millisecond retry
   deadline and consumes no payload. Continue polling at the supplied
   times. Another socket can start the lookup immediately. Route changes
   retain pending data and the TCP sequence space. The alternate path
   uses its own MTU, and its use ends at route expiry or the hold
   deadline, whichever comes first.
4. All flows on that local link share the decision. If the secondary
   also exhausts its probes, the operation fails. Suppress attempts on
   both managed routes for a fresh hold interval. The [socket service](../sockets/)
   reports `Unreachable` for pending transmissions. At the deadline,
   normal table precedence applies again and any missing mapping needs
   fresh discovery. No traffic is generated without a poll.

Observe `context.gateways.switches`, `failures`, `retry_at` and
`exhausted`. The counters count switches and terminal neighbor failures
across the context. The flag records the last failure's outcome and
limits selection only while the clock is below `retry_at`. Check
`routed.path` for the effective route. The underlying static table never
changes on a probe failure. A stale mapping can still carry traffic
during the neighbor cache's five-second delay and three unicast probes.
TCP loss alone does not change the route. Keep application deadlines
and poll promptly so each discovery can complete within the interval.
