# TCP streams and UDP datagrams on Cathedral channels

An application can write and read bytes on a provider-approved TCP
connection without a device handle. The provider decides the peer,
local link, source ports and deadline. The [two-application guest](../../../examples/streams/)
uses the same API over IPv4 and IPv6. To fetch resources on a persistent
connection see the [HTTP client](../http/). Use a separate channel for
[connected UDP](#connected-udp).

| Entry | Responsibility |
| --- | --- |
| [client.omg](client.omg) | Open, check readiness, send and receive short prefixes, request FIN and close |
| [datagram.omg](datagram.omg) | Send or receive one complete UDP datagram on the granted tuple |
| [provider.omg](provider.omg) | Attach a permit to one authenticated channel, dispatch one request, revoke one owner |
| [wire.omg](wire.omg) | Validate the page version, operation, sequence number, counts and status |
| [tests.omg](tests.omg) | Exercise malformed records, broker capacity and rollback, independent grants and stale flows |

The package imports Cathedral's existing [network contracts](https://github.com/CathedralOS/Cathedral/tree/cca8bf49a568db15db102940f8e359f5017e2a3a/source/platform/contracts/network),
[broker and IPC implementation](https://github.com/CathedralOS/Cathedral/tree/cca8bf49a568db15db102940f8e359f5017e2a3a/source/platform/services/network)
and user runtime. Network supplies [socket state](../../../stack/sockets/).
The endpoint does not need a device of its own. The trusted owner still
has to poll its NIC and validate the lease or prefix.

## Application

Use one zeroed `client.Stream` and the authenticated IPC channel supplied
at launch. One task must exclusively own the request and reply directions.
See the [consumer](../../../examples/streams/consumer.omg) and its
[Build](../../../examples/streams/build.omg) for the imports and native
kernel binding.

1. Call `client.open(gate, @mutable stream, @channel, deadline)`. Use
   an absolute deadline in kernel ticks for the entire flow. A successful
   OPEN starts an asynchronous connection or reserves an incoming
   attempt. Check `client.ready` for
   writability and the operation status. Check the [denial flags](#limit-application-bytes)
   before waiting for more credit.
2. Call `client.write` or `client.read` with a nonempty slice. A call
   waits for one local conversation turn. Network I/O can still report
   `WouldBlock`. Yield and retry within an application budget. On `OK`
   advance by exactly `count` bytes. One call transfers at most 1188
   bytes. A write confirms queue admission. A read exposes only the
   returned prefix. TCP preserves byte order and has no message boundary.
3. There is no unsolicited page delivery. An application grants more
   receive credit by reading. If it pauses, its socket's receive ring
   can fill and advertise a zero window. Other owners can keep running.
4. To shut down the write side, call `client.shutdown`. Continue reading
   until `End` and observing readiness through `Closed` for orderly
   completion. An active TCP closer can be in TIME_WAIT for 120 seconds.
   Choose an adequate deadline or provide an explicit cancellation policy.
5. `client.close` sends Cathedral CLOSE. On an active connection this
   cancels pending work. The default provider discards it silently.
   An [opt-in provider](#signal-an-early-close) can also send one TCP
   reset. After a confirmed close the same channel can open a new flow
   if its permit allows one.
   Previously sent bytes cannot be recalled.

A malformed or ambiguous reply sets `stream.failed`. Retire the channel
and close its rights. Never retry the same operation on another flow
without application knowledge of whether it took effect. A caller's
deadline alone cannot revoke the provider's authority. The provider
separately enforces its own deadline.

### Wait for readable data

`client.read_when_ready` takes the same arguments as `client.read`.
Use it with a provider supporting operation 5. Older providers reject
unknown operations and there is no negotiation on this channel.
`client.read` keeps its immediate socket check.

When no data is ready, the provider can keep one request pending per
channel. It checks the socket once per turn for up to 100 ms of provider
time. A new check at or after that limit returns `WouldBlock` and leaves
any data for the next call. Scheduling, device work and IPC may delay
the reply. The client's own absolute deadline still applies. Never send
a concurrent command to the same stream, including a second read or
a CLOSE. A provider can revoke a waiting stream independently.

See the [two HTTP readers](../../../examples/resources/reading.md) for
a live example with both applications waiting simultaneously.

## Connected UDP

The [guest applications](../../../examples/streams/datagrams/) resolve
DNS records and check datagram boundaries on two independent channels.

The provider calls `attach_datagram` with the same channel, permit
and deadline as `attach`. A single OPEN fixes the local and peer
addresses and ports. The next OPEN advances the local port. A fresh
socket generation rejects stale handles. No application message carries
a destination or selects a protocol. Both endpoints must support the
datagram operations. Using a TCP-only operation on this channel or a
datagram operation on a TCP channel is a terminal protocol error.

If the application must receive before it sends, call
`enable_receive_first` once after `attach_datagram` and before OPEN.
The provider will resolve the fixed neighbor on OPEN, without sending
a UDP payload or spending write credit. A datagram still needs the
right scope, source, destination and neighbor mapping. This option
cannot be applied to TCP, changed after the first OPEN, or selected by
an application page. [Two Chat guests](../../../examples/streams/guests/)
use it so the receiver can validate the sender's first greeting.

1. Give [datagram.omg](datagram.omg) one zeroed `Socket`. Use `open`
   and `ready` with the usual absolute kernel tick deadline.
2. `send` queues one whole datagram of 0–1188 bytes. A larger page
   fails locally. A lower provider send ceiling can also return
   `TooLarge`. A full transmit queue returns `WouldBlock`. Queue
   admission gives no remote delivery guarantee.
3. `receive` or `receive_when_ready` takes a caller buffer. `OK` with
   a zero count means an empty datagram was consumed. A zero-length
   buffer can accept exactly that case. `WouldBlock` leaves the buffer
   untouched. `TooSmall` returns the required count, leaves the packet
   queued and exposes no prefix. Retry with a larger buffer. A packet
   beyond the 1188-byte channel limit is dropped and reported once as
   `TooLarge`. The provider increments `oversized` and charges one
   dropped datagram without charging any read bytes.
4. There is one receive slot. While it is full, another authorized
   datagram is dropped and counted against this socket owner. Other
   owners keep their own queues. A deferred receive follows the
   [same wait rules](#pending-reads) as a stream. UDP has no FIN or
   EOF. Use `close` to release the local socket and discard pending work.
   Even a provider using the reset policy emits no reset for UDP.

## Provider

[This guest](../../../examples/streams/provider.omg) integrates two
endpoints with one broker, one socket service and a round-robin device
loop. Use one trusted `provider.Endpoint` per channel.

- Authenticate channel roles from the launch or delegation. Supply a
  `Permit` with a distinct nonzero socket owner, a different listener
  identity, a broker service ID, one authorized route binding, a limit
  of 1–16 attempts and positive byte budgets. Reserve consecutive source
  ports starting at `route.local_port`. Supply a future absolute
  `route.expires` in monotonic milliseconds. The socket send limit is
  1–32768 bytes. The broker rate must be at least 2400 bytes per second.
  Give a fresh endpoint to `provider.attach`. A failed reservation releases
  its partial grants. Never share an owner with a different endpoint.
- Call `provider.step` once per active channel per turn. Supply a fresh
  initial TCP sequence from the trusted provider for a possible OPEN,
  the current kernel tick for a nonwaiting receive and the corresponding
  monotonic millisecond sample for Network. The demonstration uses fixed
  test sequences. A deployment needs its own sequence policy.
- Continue driving [socket input and output](../../../stack/sockets/)
  between turns. Check address validity, permissions and clocks before
  every operation. An expired permit, lost channel or malformed command
  stops only that endpoint. `step` returns false on failure. It also
  marks the endpoint inactive after its last permitted close. Its
  `last` account snapshot precedes automatic revocation. Inspect
  `attempts`, `closes`, `requests`, `dropped` and `rejected` separately.
- Call `provider.revoke` to stop work immediately, including on device
  or address loss. This retires that owner's socket and both broker
  grants. The caller remains responsible for releasing the IPC rights.
  Retire the endpoint, including its local port allocation, before
  replacing its policy. Follow the socket service's
  [tuple reuse guidance](../../../stack/sockets/#delay-tcp-reuse-after-forced-teardown).

### Limit application bytes

After attaching an endpoint, the trusted provider can set
`provider.set_byte_limits(@endpoint, @table, @mutable service, limits, now)`.
Use `model.ByteLimits { read: ..., write: ... }` from
[the socket service](../../../stack/sockets/#total-payload-limits).
The call checks the clock and both grant identities. It succeeds only
once, before the first OPEN. If the required policy cannot be set,
revoke the endpoint before serving requests. The client has no command
for changing these limits.

The totals span reconnects or accepted children on this grant. A TCP
write or read may complete with just the remaining prefix. ACKs and
cancellation do not restore spent credit. An exhausted direction
returns `Denied`, including on a deferred read. That refusal does not
revoke the other direction. EOF still returns `End` after the buffer
is drained. Client readiness uses `read_denied` and `write_denied` to
distinguish these conditions from temporary backpressure. A zero
remaining allowance denies even an empty datagram.

UDP remains atomic. When a queued datagram exceeds the remaining
read allowance, `read_denied` is true for that message. A receive
attempt returns `Denied`, discards that datagram, increments
`endpoint.over_budget` and charges one drop without delivering any
bytes. A smaller packet can then fit. A denied receive with no
queued message records no drop. Recheck readiness after a refusal.
An over-budget send also returns `Denied` even if a smaller message
would still fit. The per-message size ceiling still applies.

**Upgrade readers first.** The page header and original three readiness
bits are unchanged. The two additional bits appear only on an explicitly
limited grant. Rebuild readers for the new `client.State` before the
provider enables this policy. An older reader rejects an unfamiliar
mask as `Invalid`, marks the conversation failed and must not retry an
ambiguous operation. Leaving the policy disabled preserves the previous
encoding on that grant.

The [mask test](tests.omg) exercises every combination through bit 4,
plus an unknown bit. With the original decoder from Network
`7ae8f406e30162da9e504a6731591e3956b43325`, native and Psi comparisons
accepted all six original masks (0, 1, 2, 3, 5 and 7) and returned
`Invalid` with zero count for each new mask (8, 10, 16, 17, 21 and 24).
The [two-worker example](../../../examples/streams/#bound-total-application-bytes)
uses independent caps over real guest channels.

### Size segments to the route

For an outgoing TCP grant, call
`enable_path_mss(@mutable endpoint, @broker, @mutable service, now)`
after attaching the endpoint and before its first OPEN. Check the
return value. The provider can request this once. Datagram and listener
workers, inactive or expired permits, a regressing clock and a second
configuration are refused. No IPC request selects an MTU.

On each new OPEN, the provider asks the [socket service](../../../stack/sockets/#use-the-route-mtu-for-tcp)
to check the live route before sending a SYN. Success increments
`endpoint.path_enabled`. A failed check increments `endpoint.path_refused`,
cancels the new socket and returns `Denied` on the readiness check.
Close the failed flow before trying another OPEN. A later attempt within
the same permit checks the route again.

The [download example](../../../examples/resources/download/#compare-two-grants)
enables this for one connection. The other worker keeps the 536-byte
default. Application credit, request size limits, deadlines and
cancellation policy are independent of the segment limit.

### Monitor an idle stream

Keepalive starts disabled. After attaching a TCP endpoint and before its
first OPEN, the provider can call
`set_keepalive(@mutable endpoint, @broker, @mutable service, policy, now)`.
Supply a [policy](../../../stack/endpoints/tcp_window/keepalive.omg) in
monotonic milliseconds. `defaults()` selects a two-hour idle period,
75-second intervals and nine probes. An all-zero policy disables checks.
The call rejects UDP, invalid settings, a stale clock or grant and any
change after the first OPEN. Always check the result.

The setting applies separately to every outgoing connection or accepted
child within that permit. No IPC message can select or change it. Keep
polling the device. A missed probe set reports `TimedOut` on the same
readiness and I/O calls as other transport failures. A deferred read can
still report `WouldBlock` while probes continue. A timeout proves only
that the local transport stopped waiting. Close the IPC flow before
opening another, and check the attempt budget, tuple and deadlines.
The service never repeats application writes. See the
[reconnect example](../../../examples/streams/#reconnect-after-a-timeout).

### Probe the last unacknowledged write

After attaching a TCP endpoint and before the first OPEN, call
`enable_tail_probe(@mutable endpoint, @broker, @mutable service, now)`.
Check its return value. Only the trusted provider can request this
once per grant. The call rejects datagrams, stale clocks and inactive
or expired grants. No IPC command can opt in.

On the first writable WRITE of each new connection or accepted child,
the provider attempts to enable the [TCP tail probe](../../../stack/endpoints/tcp_window/#probe-the-last-data-segment).
A successful configuration increments `endpoint.tail_enabled`. An
ineligible connection, including a peer that declined SACK, increments
`endpoint.tail_skipped` and keeps ordinary TCP recovery. A blocked
write before admission does neither.

Keep servicing both input and output. One probe can repeat a fully
retained segment when an RTT sample exists and the receiver has credit.
The socket driver reports `event.tail_probe` separately from
`event.retry`. The [guest example](../../../examples/streams/#recover-a-lost-write)
checks both counts and the socket generation while a different owner
keeps a zero window. Revoke via the provider to release both IPC and
socket grants and cancel outstanding timers.

### Serve incoming connections

The [server](../../../examples/streams/server.omg) shares one existing
[listener](../../../stack/sockets/#accept-connections-from-an-approved-peer)
between two authenticated IPC channels. A worker can only claim a
connection from the IP and local port the provider already authorized.

1. Grant the listener owner enough sockets for the listener and backlog.
   Call `service.listen` and drive SYN admission. Assign a distinct
   account to each worker. The listener, its unclaimed connections and
   all workers share the service's eight socket slots.
2. Set `Worker.provider` to the listener owner. Set `owner`, `service`,
   `connections`, `send_bytes` and `bytes_per_second` as for an
   outgoing permit. Set `expires` no later than the listener deadline.
   Pass the channel, listener handle, worker and current milliseconds
   to `provider.attach_listener` after the endpoint, broker and service.
3. Drive each active endpoint once per turn. A successful OPEN spends
   one attempt. Only READY can claim the oldest established child.
   Until it succeeds, READ, READ_WHEN_READY, WRITE and SHUTDOWN return
   `WouldBlock` without touching the backlog. Yield between checks.
   An accepted connection can already have data and EOF. Readiness
   for writing is independent of EOF.
4. Check `accepted` and `peer_port` on the endpoint. The port describes
   the last accepted connection and clears on a new OPEN. The worker
   receives only its existing stream protocol. No application selects
   a socket, worker identity or peer. Each worker owns at most one
   accepted socket at a time.
5. A CLOSE before assignment releases the attempt without consuming a
   child. After assignment it releases only that worker's connection.
   Revoke all worker endpoints as well as the listener to stop the
   service. Replacing the listener invalidates its old handle and
   cannot authorize another claim through it.

### Let a listener service the last ACK

The [paired HTTP server](../../../examples/streams/guests/http.md)
sends FIN first. Its worker has one socket and two requests to serve.
Call `provider.retain_time_wait(endpoint, table, service, now)` once
after `attach_listener` and before OPEN to let READY return `Closed`
after both FINs, the last outgoing ACK and a fully drained read queue.
The worker still sends CLOSE to finish its broker flow. There is no
new command on the channel.

On successful [transfer](../../../stack/sockets/#give-a-worker-its-socket-credit-back-after-fin)
the worker can open another flow, and `endpoint.retained` increases
once. This cumulative count does not decrease on expiry. The original
listener owner pays for the remaining TIME_WAIT interval. Budget one
slot for each simultaneous retention as well as the listener and
backlog. Keep polling the service. If the transfer cannot proceed,
READY keeps reporting the normal socket state and the worker keeps
paying for the slot. Ordinary EOF alone never transfers a socket.

### Pending reads

`provider.step` accepts one event, then checks any earlier waiting
read. An accepted CLOSE removes the wait before another flow can open.
A malformed second request is terminal for that endpoint. Other owners
keep their slots and deadlines. After a deferred reply, give the device
and both applications a turn before going idle. A client may issue its
next command immediately.

The provider retains only metadata. It verifies the grant, broker flow,
command number and socket generation before reading again. The normal
reply path publishes a fresh page with the original flow tag. A timeout
or failed reply at the IPC layer still requires retiring that channel.
`deferred` counts held reads. `resumed` counts those producing a result
before timeout, including socket errors and EOF. `timed_out` counts
`WouldBlock` replies and `abandoned` counts waits removed during
teardown. These counters describe provider decisions. They cannot
prove the client received a reply.

For callers driving the state machine directly, a true result from
`execute` with `page.size == 0` indicates a pending operation. Call
`resume` on later turns while the flow remains active. Publish only a
nonempty successful reply and use the original flow identity.

### Signal an early close

A trusted provider can run `provider.step_with_reset` in place of
`step`. Add a final mutable [Ethernet frame](../../../stack/transport/frame.omg)
argument. The provider chooses this policy before granting the channel.
No client operation, broker format or device right changes.

1. Supply an empty frame per turn. An accepted CLOSE on a live stream
   can call [socket abort](../../../stack/sockets/service.omg) while
   the route and both broker grants remain current. It immediately
   retires the handle and abandons any waiting read. An orderly shutdown,
   a stale handle, expiry, revocation, a failed command and a missing
   usable next hop emit no reset.
2. Submit a nonempty frame at most once on the granted link in the same
   turn. Check the deadline again and discard it on revocation, expiry
   or transmission failure. This is best effort. The remote TCP may
   miss the frame or challenge its sequence number if earlier data was
   lost. A successful CLOSE confirms local release only.
3. Continue stepping active endpoints. After a final reset the provider
   keeps its grants for transmission and retires them on the next turn
   without consuming another command. A stopped provider must still
   revoke each active endpoint. The [gallery exercise](../../../examples/gallery/reset/)
   checks sequence numbers, Linux socket state and progress on the
   second channel.

`control_with_reset` serves an existing provider driving the lower-level
control dispatcher. Call it only for an accepted event immediately after
Cathedral's binding dispatch. Pass the trusted reset policy and mutable
output frame. The caller owns final revocation in this mode.

## Page format

Use Cathedral OPEN, CHECK and CLOSE unchanged. The kernel provides the
channel identity. A shared page carries the broker-issued flow tag
outside its message. Requests contain no owner, service, peer, route or
deadline. Each flow starts its command number at 1 and increments it
once per reply. Close before the 32-bit counter would wrap.

| Byte offset | Field | Values |
| --- | --- | --- |
| 0–3 | Version and direction | Request `4e535401`, reply `4e535481` |
| 4 | Operation | 1 read, 2 write, 3 readiness, 4 shutdown, 5 read when ready, 6 send datagram, 7 receive datagram, 8 receive datagram when ready |
| 5 | Status | Zero for a request. The [reply mapping](wire.omg) reserves 13 for TooSmall and 14 for TooLarge |
| 6–7 | Count | Requested or transferred bytes. Required bytes for TooSmall. Zero on other failures and shutdown. Readiness values are 1 readable, 2 writable, 4 EOF, 8 read denied and 16 write denied. EOF requires readability. Denied directions cannot also be ready |
| 8–11 | Command number | Nonzero, echoed by the matching reply |
| 12 onward | Payload | Only write/send requests and successful read/receive replies have a body, exactly the indicated size |

All multibyte values use network byte order. Operation and status bytes
are independent of Omega enum positions. The broker charges both the
header and body against each grant on request and response. A stale tag
or refused page delivery can be dropped without a reply. An out-of-order
command in an authenticated page revokes that endpoint. If a reply fails
after an operation, the operation may already have taken effect.

Run `make check-integrations/cathedral/streams` from Network with the
[pinned sibling checkout](../../../examples/cathedral/README.md#which-compiler-to-use).
The [guest procedure](../../../examples/streams/) tests real IPC,
shared pages, network frames and independent Linux peers.

## Check a request before granting another service

Use [provider.step_checked](provider.omg) with a one-connection permit
and a nonempty, fixed request. Keep [Progress](exchange.omg) and the
same response buffer for the entire flow. A write must match the
remaining request prefix before any byte enters the socket. Datagrams
must match the entire request. Reads may start only after the last
request byte was accepted. Allow one received datagram or successive
stream reads up to the supplied capacity. Short writes advance by the
accepted count. A deferred timeout consumes no data. Check every return
value, including CLOSE. Submit any final TCP reset at most once as
for `step_with_reset`. Discard the transcript and revoke on failure.

A well-formed but impermissible command consumes one command number
and returns `Denied` with count zero. The provider increments
`endpoint.denied` on each such page. Once denied, later pages on that
endpoint return the same status without touching the socket, even when
the bytes would otherwise match. Only the CLOSE control is needed.
Malformed pages and stale flow IDs still fail without a data reply.
Check `endpoint.denied == 0` before using a transcript. Never promote
a denied flow to another service.

A short write can already expose a valid prefix. Each additional
offer is checked as a whole. A bad suffix cannot retract earlier
bytes, and none of the matching bytes in that failed offer will be
sent. [The refused requests](../../../examples/resources/dns/dispatch/refusals.md)
measure this boundary with real Linux readers.

The provider sees only the delivered prefix through `received` and the
`answered` flag distinguishes an empty datagram. Only trust a response
after a successful close, a complete request and an independent check
of the response framing, contents and lifetime. This mechanism has no
power to issue a permit. Do not mix stepping modes on one endpoint.
The [service example](../../../examples/resources/dns/dispatch/)
checks each DNS query and permits one exact GET over a fresh flow.
