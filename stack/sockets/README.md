# Concurrent UDP and TCP sockets

Give one provider a `model.Service` and drive several IPv4 and IPv6 sockets
over the [standalone transport](../transport/). No host APIs, OS checkout,
threads or implicit I/O are needed. The provider serializes calls and
transmits each frame once. The library multiplexes connections and tracks
progress between calls.

| Start here | Responsibility |
| --- | --- |
| [service.omg](service.omg) | Grant an owner a budget. Open, read, write, check readiness, shut down, cancel and revoke |
| [model.omg](model.omg) | Handle, result, interest state, limits, counters and provider storage |
| [inbound.omg](inbound.omg) | Admit valid SYNs from an approved address, bound the queue and claim established connections |
| [driver.omg](driver.omg) | Demultiplex input, schedule one outgoing frame at a time and determine the next timer |
| [wait.omg](wait.omg) | Check up to eight interests for one owner and return a readiness mask |
| [accounts.omg](accounts.omg) | Charge pending bytes, reject duplicate tuples and reclaim expired or retired slots |
| [reuse.omg](reuse.omg) | Keep recently retired TCP tuples out of circulation after forced teardown |
| [paths.omg](paths.omg) | Keep the next-hop cache while shared and release the last reference |
| [syn_cookie.omg](syn_cookie.omg) | Stateless RFC 4987 SipHash-2-4 SYN cookie generation and replay-window validation |
| [scalable.omg](scalable.omg) | Caller-sized account/slot slices (>4 owners, >8 sockets), IPv4/IPv6 wildcard listeners, and SYN flood defense |
| [tests.omg](tests.omg) | Exchange messages entirely in memory, with loss, short reads, quota limits, expiry and cancellation |
| [scalable_tests.omg](scalable_tests.omg) | Verify 16-owner/64-slot pools, wildcard listeners, 20-SYN flood stateless cookies, and revocation |

## Provider boundary

Keep all mutable state in trusted provider memory. Authenticate a nonzero
owner ID from the calling channel. A handle only identifies a slot and
generation within this service. Never derive the owner, policy, route
scope or peer permissions from a request's claimed identity or the frame.
Use separate services for independent trust domains. All clocks and
absolute deadlines use monotonic milliseconds.

1. Start with a zeroed service. Install [routes](../routing/) for the
   assigned local addresses in `service.context.routes`. The service
   exclusively owns the associated neighbor cache. Answer ARP and NDP
   solicitations separately for configured addresses only.
2. Use `service.grant` for up to four owners. A policy selects a single
   nonzero scope, a slot ceiling of 1–8, a pending send budget of
   1–32768 bytes, and a future expiry. A ceiling is shared across that
   owner's sockets. It does not reserve slots against other owners.
   To also cap total payload, [set byte limits](#total-payload-limits)
   immediately after the grant. Revoke an old policy before replacing it.
3. Authorize the exact local and remote addresses, ports, scope, transport
   and deadline before every `open`. Supply a `routed.Binding`. A zero
   binding expiry inherits the grant deadline. Requests exceeding the
   grant fail. `Datagram` uses connected UDP. `Connect` and `Passive` use
   TCP with SACK and a fresh caller-supplied initial sequence number.
   Passive mode knows the full peer tuple in advance. The same local
   and remote pair can coexist on TCP and UDP, but a second socket
   for the same scoped transport tuple is refused.
4. Advance each flow with the event loop below. Use `shutdown` for an
   orderly TCP FIN after pending bytes. Keep draining through EOF and
   polling through closure. `cancel` immediately forgets a single
   socket silently. `revoke` removes every socket and unused mapping for that
   owner. Call it on authority loss or client disconnect. Retire and
   recreate bindings if address ownership changes.
5. While authority remains live, a provider can interrupt an individual
   TCP stream with `abort(service, owner, handle, out, now)`. A successful
   call records one cancellation and releases the socket immediately.
   Submit a nonempty `out` once on the approved scope. Only Open and
   CloseWait streams with a current route and usable neighbor can emit
   a reset. The peer may miss or reject a reset, especially if earlier
   data is still in flight. No retry or neighbor probe is scheduled.
   Listeners, unaccepted children, UDP sockets, stale handles, expired
   authority and a backwards clock all fail with empty output.

Cancellation, expiry and revocation discard pending work. Already emitted
frames cannot be recalled. Only explicit `abort` can produce a reset. A
handle generation protects local references only. Use fresh application
transaction IDs and validate each reply. The provider must enforce its
address policy and authenticate peers where needed.

For two authorized default routers on one IPv6 link, optionally enable
[failover](../transport/#two-ipv6-default-routers) on `service.context`
before granting any owner access. Pending writes and listener priming
share the same neighbor probe budget. Observe `Unreachable` after both
routers fail and inspect the shared counters for the cause. The
[portable tests](tests.omg) exercise two owners, wrong MAC refusal,
expiry, return to the primary and shared terminal failure.

## Repair a lost short response

Call `service.enable_early_retransmit(service, owner, handle, now)`
once after connecting or accepting and before writing. The socket
must be established with SACK, an empty send queue and live
authorization. The option is independent of timestamps and off on
new sockets. Keep servicing deadlines even without a new frame.
Grant expiration wins over a simultaneous repair. See the
[bounded policy](../endpoints/tcp_window/#recover-a-short-flight)
and [Linux examples](../../tests/tcp_linux/recovery.md).

## Probe the final segment

For a lost tail, call
`service.enable_tail_probe(service, owner, handle, now)` under the
same conditions. The option needs a new RTT sample and enough peer
credit. It can be enabled separately or alongside early retransmit.
Neither option grants more time or send credit. Cancel, revoke or
expire the socket to end all pending work.

A driver event with `tail_probe` repeats existing application bytes.
Count these separately from `retry`, `probe` (zero-window persist)
and `keepalive`. The [endpoint](../endpoints/tcp_window/#probe-the-last-data-segment)
specifies the timer and ACK rules. The [Linux captures](../../tests/tcp_linux/tail.md)
show an ordinary timeout following loss of both copies.

## Use the route MTU for TCP

A trusted provider can call
`service.enable_path_mss(service, owner, handle, now)` once after
opening a fixed TCP tuple and before its first SYN. For accepted
children, set `path_mss: true` on the provider's `model.Opening` for
`driver.input_with_opening`. Existing callers constructing a full
`Opening` literal should add `path_mss: false` or use `..` for defaults.
The shorter `input_with_syn` path retains the 536-byte default.

No caller supplies an unchecked MTU through this API. The lookup must
return a live, authorized route. Reject wrong owners, stale grants and
handles, regressing clocks, listeners, datagrams and late changes. The
[transport](../transport/) checks the MTU again before each send.
It can reduce the [segment size](../endpoints/tcp_window/#size-segments-to-a-verified-path)
after verified feedback or a route change. A larger route will not
raise the limit on an existing socket.

The [tests](tests.omg) exercise both families with timestamps. They
reject scope and link mismatches and uncorrelated ICMP, then use a
verified quote to reduce an outstanding 1500-byte IP packet to a 1280-byte
path limit. Resegmentation preserves every byte and charges once. Route
replacement covers a further IPv4 decrease and an IPv6 link that permits
larger packets. See the [Linux captures](../../tests/tcp_linux/throughput.md)
for measured transfer costs.

## Select TCP timestamps per socket

Timestamps are off by default. On a fixed active or passive tuple,
call `service.enable_timestamps(service, owner, handle, first, now)`
once after `open` and before the first SYN in either direction.
The service rejects stale handles, wrong owners, expired permissions,
regressing time, datagrams and listening sockets.

For new listener children use `driver.input_with_opening` in place
of `input_with_syn`. Pass `model.Opening` with the initial `sequence`,
`timestamps` enabled and a fresh independent `first_timestamp` per
admission. Zero is valid. An existing connection keeps its own
settings. The shorter `input_with_syn` API leaves timestamps disabled.
The [endpoint](../endpoints/tcp_window/#negotiate-tcp-timestamps)
handles option negotiation, stale segments and wrapping. See the
[Linux example](../../tests/tcp_linux/timestamps.md) for both roles.

## Monitor an idle TCP peer

Call `service.set_keepalive(service, owner, handle, policy, now)`
after connecting or accepting. The provider chooses this per socket.
A wrong owner, stale generation, unaccepted child, listener, datagram,
expired grant, terminal state, invalid policy or regressing service
clock returns false. The [policy and timers](../endpoints/tcp_window/#probe-an-idle-connection)
are disabled by default. Setting them never extends the owner or route
deadline. A fresh generation begins with no keepalive.

The normal poll and wait loop drives the timer. A frame marked
`keepalive` tests an idle connection. The independent `probe` flag
identifies TCP persist. If every idle check goes unanswered, `ready`
reports `TimedOut` and the service retires only that socket. The
[Linux TAP run](../../tests/tcp_linux/idle.md) tracks three grants
through loss, an application echo and terminal cleanup.

## Delay TCP reuse after forced teardown

Choose once, before opening any socket. Call
`service.delay_reuse(service, 120000)` for a 120-second exclusion
interval. A zero duration, a second configuration or an attempt to start
after opening sockets returns false. The default leaves retirement policy
to the provider.

[Normal TCP closure](../endpoints/tcp_window/) is unchanged. The active
closer keeps its socket in TIME_WAIT for 120 seconds after the latest
accepted FIN and can still acknowledge a retransmission. After normal
closure the endpoint releases the tuple immediately. No extra delay is
added to a completed TIME_WAIT or the passive closer's final ACK.

With the delay enabled, cancellation, revocation, expiry, abort, reset
and transport failures release the slot but preserve the scoped local and
remote IP addresses and TCP ports. This also covers an interrupted
TIME_WAIT. There is no connection state left to acknowledge a FIN or
other traffic. Choose a delay long enough for the link's maximum packet
lifetime. An interval shorter than TIME_WAIT may allow earlier reuse
after revocation.

- `open` can report `Conflict` across grants and owners. A listener can
  reopen immediately. A SYN for a held tuple is silently discarded.
  Different ports and UDP stay independent.
- Untimed `cancel` and `revoke` start the interval on the next valid
  timed call. Poll after them, before sleeping. Timed retirement starts
  at the service's observation of the event. At the deadline the next
  timed operation frees the entry before checking admission.
- Each live TCP endpoint, including an unclaimed child, reserves a record.
  Listeners and UDP reserve none. Sixteen total records permit an entire
  eight-slot service to be replaced once. At capacity new TCP attempts
  report `Full`. No unexpired record is evicted. Existing streams can
  still close, and UDP can use free socket slots.
- `service.reuse.active` counts reservations and `count` counts held
  records. `pending` marks untimed retirements awaiting a clock reading.
  The earliest release appears in `next` and in the final idle poll
  deadline. A provider restart loses all records. Keep separate state
  across restarts if the same addresses may be assigned again.

The [Cathedral listener](../../examples/listening/) exercises live Linux
connections before and after retirement. The [portable tests](tests.omg)
cover a delayed SYN against a replacement listener, staggered reset
deadlines, full capacity, uninterrupted and revoked TIME_WAIT, and
immediate reuse with different sequence spaces when the delay is off.

## Receive UDP before sending

For a connected UDP service whose approved peer sends first, use
`service.receive_first` with the same owner and exact binding as `open`.
The first driver poll can then initiate ARP or NDP without sending
application data. Continue polling for retries, queued replies and route
changes. An unreachable next hop retires the socket. Until the next hop
is usable, input is discarded and cannot start resolution. The peer may
need to retry its first datagram.

Ordinary `open` in Datagram mode continues to defer discovery until a
write. Neither mode accepts an unknown source port or IP address.
Cancellation clears the discovery setting before the slot is reused.

## Accept connections from an approved peer

Use `service.listen` when the provider permits one specific remote IP to
connect from any nonzero TCP source port. Supply the same binding as
`open` with `remote_port = 0`, a backlog of 1–7 and a positive pending
interval in milliseconds. The listener needs one socket slot. The
backlog must fit within the owner's remaining policy ceiling after
counting the listener. Other sockets may still compete for space. Each
admitted handshake consumes an ordinary slot and counts against both
the owner's limit and the service's eight-slot capacity.

- Poll the driver even before the first connection to resolve the
  approved next hop. For incoming frames use `driver.input_with_syn`
  with a fresh provider-supplied initial sequence number. The ordinary
  `driver.input` still works for control, established and fixed-peer
  traffic but cannot create new sockets. Exact tuples take priority.
  A new admission requires the configured link, scope, IP addresses,
  local port, usable neighbor, valid checksums and a supported SYN.
  There is no wildcard peer IP, SYN cookie or reset on refusal.
- The pending interval covers the entire period from SYN until application
  acceptance, including the handshake. It is capped by listener expiry.
  Duplicate SYNs neither allocate another slot nor extend that timer.
  The child stays private until accepted. A successful SYN event identifies
  the listener. Never return an unclaimed child handle from driver events
  to an application.
- Watch for listener readability. `available` reports the number of
  established, unclaimed sockets. Call `service.accept` until
  `WouldBlock`. The oldest eligible connection by SYN admission is
  returned first, with the actual peer port and a fresh handle.
  Its expiry becomes the listener's original binding deadline. Data
  and FIN received before acceptance are preserved.
- Cancel the listener to stop admission and release all unclaimed
  children. Claimed sockets remain independent. Revoke each current
  owner to release its sockets. Reading or writing a listening socket
  directly returns `Invalid`.

See the [dual-stack listener lab](../../tests/tcp_linux/accept.md)
for three concurrent Linux clients, data before acceptance and
listener cancellation while the accepted sockets remain live.

### Hand an accepted connection to another account

Only the trusted provider selects the listener owner, handle and
destination owner. Use `service.listener_binding(service, owner,
listener, now)` to read the listener's fixed authorization. A zero
local port means the listener is unavailable. Revalidate the handle
on each operation.

`service.accept_for(service, owner, listener, worker, now)` claims
the next eligible connection directly into an existing worker account.
Both accounts must be live, distinct and on the same scope. The worker
must have socket credit. Refusal leaves the live queue intact. Ordinary
deadline processing still applies.

On success a new generation invalidates any previous handle to this
slot. The listener owner regains one socket credit. The worker now
owns the slot and pays for reads and writes under its send limit. The
earlier of the worker grant and listener binding deadlines applies.
Socket count, route references and tuple reservations stay unchanged.
Revoking the listener owner does not recall a transferred connection.
To revoke the entire service, include all its workers.

### Give a worker its socket credit back after FIN

A server sending FIN first can finish a response in milliseconds and
still spend 120 seconds in TIME_WAIT. With one socket per worker, the
next request would have to wait for that timer. The provider can call
`service.return_time_wait(service, owner, listener, worker, handle, now)`
to move this transport state back to the exact listener owner. Only
children transferred by `accept_for` qualify.

| Result | Meaning |
| --- | --- |
| `OK` | One live reservation moved to the listener account. The worker handle is stale. |
| `WouldBlock` | The connection still has data, a pending ACK, or no live TIME_WAIT interval. |
| `Full` | The listener account lacks socket credit or a new generation cannot be issued. |
| `Denied` | The listener, worker or child no longer matches the original assignment. |
| `Clock` | Time went backwards. |

The transfer keeps the original socket deadline, possibly shorter than
the TCP timer. It neither drains bytes nor emits an ACK. Continue
driving `input` and `poll` on the service. A duplicate FIN can restart
TIME_WAIT and elicit a new ACK under the listener account. This socket
uses no backlog position and never appears in `accept`. It still
occupies a service slot. Count it separately when sizing the listener
and leave capacity for new handshakes.

A worker revocation after transfer leaves the listener's socket alive.
Revoking the provider retires the remaining transport state immediately.
Use [tuple retirement](#delay-tcp-reuse-after-forced-teardown) when forced teardown must also
delay reuse. Only an actual transport closure increments `service.closed`.

## Event loop and readiness

- Call `driver.input` on a frame with the observed scope and a reachable
  interval of 1–3600000 ms. Only matching admitted sockets receive
  data. New connections require the explicit SYN admission path. Deliveries preserve
  UDP boundaries. A packet arriving while the receive slot is full is
  dropped and counted. The first message remains readable. To reject
  a queued message explicitly, call `service.discard_datagram` with
  the current owner and handle. Success charges one drop and no read
  bytes. An empty queue or a TCP handle returns false.
- Call `driver.poll` after input, application operations, route changes
  and each due timer. Send exactly the returned nonzero `frame.size`
  bytes once on the event's scope. An unsent frame counts as loss.
  A rotating cursor moves past each transmitter. Repeat until size zero,
  subject to your output budget. The final idle event gives the earliest
  nonzero timer, including policy expiry. A zero deadline means no timer.
  Poll again immediately after yielding if output remains.
- `service.ready` is level-triggered. `available` gives contiguous TCP
  bytes or one complete datagram. A readable empty UDP packet has
  `available == 0` and `eof == false`. TCP returns `End` when FIN has
  arrived and buffered bytes are drained. `room` gives the writable
  prefix or the current UDP queue budget, subject to the route MTU.
- For a group of handles, call `wait.probe` with a caller-owned set, a
  future absolute wait deadline and the most recent idle timer. On
  `OK`, bit `i` in the mask selects watch `i`, including terminal or
  refused handles. Recheck `ready` for the reason. On `WouldBlock`,
  await a frame, a local operation or the returned deadline. The wait
  itself times out at equality. Drop the set to abandon the wait.
  Timing out or dropping a wait leaves the sockets intact.
- After processing timers or a poll, observe readiness **before sleeping**.
  Terminal failures release storage immediately. A handle can still
  observe `Expired`, `Closed`, `Cancelled`, `Reset`, `TimedOut`,
  `TooLarge` or `Unreachable` until reuse. A stale or revoked handle
  returns `Denied`. Grant expiry and socket expiry take precedence over
  packet input and application work at the same timestamp. Time moving
  backward is refused.

## Storage and accounting

There are eight slots. Each reserves the [windowed endpoint](../endpoints/tcp_window/)
with 4096-byte send and receive rings, two fixed 1472-byte datagram
buffers and per-channel PMTU history. The service fits in bounded
provider storage. Size it with the host's stack or arena limits in mind.

TCP writes accept a prefix. A UDP write queues a complete datagram or
nothing, up to 1472 bytes on IPv4 and 1452 on IPv6. Path MTU may be lower.
A failed route, exhausted resolution or a later MTU rejection retires
the socket. A short UDP read returns `TooSmall` with the required size
and leaves the message queued. `WouldBlock` consumes nothing.

`service.pending` counts queued UDP bytes and all TCP bytes awaiting a
cumulative ACK, including unsent bytes. It excludes retransmissions.
`service.account` reports live occupancy and high water, bytes accepted
from and delivered to the owner, dropped datagrams, cancellations and
expiry. These counters last for the grant. Global service counters
survive account retirement. Rate limits, fair input processing and output
scheduling budgets remain provider responsibilities.

## Total payload limits

For a grant that should stop after a fixed amount of application data,
call `service.set_byte_limits(service, owner, limits, now)` once before
opening any socket or accepting a child. Check the boolean result. If
setup fails, revoke the grant before dispatching application work. Existing
grants have no cumulative cap by default.

`model.ByteLimits.read` and `.write` set independent totals across all
sockets on this grant, including later connections. An accepted worker
uses its own grant. `account.limited` identifies the optional policy.
Subtract `account.read` and `.written` from the corresponding `account.limits`
fields for remaining bytes. A successful read charges the bytes copied
to the application. A successful write charges bytes queued, even if
later cancelled or lost. ACKs release pending send capacity. Closing
a socket, ACKs and retransmissions leave these totals unchanged.

- TCP may return a shorter prefix. If the total runs out, further calls
  in that direction return `Denied`. An already visible EOF returns `End`.
  The other direction and transport acknowledgements can still progress.
- UDP requires enough remaining bytes for a whole message. A denied read
  leaves the datagram queued for explicit `discard_datagram`. A zero
  remaining allowance also denies empty datagrams. Positive byte credit
  allows empty messages without charge. Bound message counts separately.
- `ready` clips `room` and `available` to what can be delivered. A permanently
  exhausted direction or a queued datagram too large for the remaining
  read allowance sets `write_denied` or `read_denied`. The wait mask selects
  these conditions so callers can stop waiting. A UDP write larger than
  positive remaining credit can fail even while a smaller one fits.

These limits count payload crossing the application boundary. They do
not bound packets or headers, receive-buffer occupancy, CPU time or
retries. Peers can still send excess bytes. The provider chooses when to
abort a stream, discard a message or revoke the grant.

The [Linux grant lab](../../tests/tcp_linux/allowance.md) checks what
reaches each peer and which bytes reach the owner.

Run `make check-stack/sockets` for native and Psi comparisons. The
[Linux peer lab](../../tests/tcp_linux/sockets.md) uses the same service
to run DNS and HTTP on both families, lose a request, retire grants and
discard late replies on a private TAP link.
