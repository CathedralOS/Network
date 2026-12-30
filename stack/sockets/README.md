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
| [paths.omg](paths.omg) | Keep the next-hop cache while shared and release the last reference |
| [tests.omg](tests.omg) | Exchange messages entirely in memory, with loss, short reads, quota limits, expiry and cancellation |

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
   Revoke an old policy before replacing it.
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
handle generation protects local references only. Reserve recently used
tuples against delayed packets, especially after forced teardown. Use
fresh application transaction IDs and validate each reply. Neither the
provider's address policy nor authentication of on-link peers is supplied
by this package.

For a live exercise, [the Cathedral listener](../../examples/listening/)
revokes its grant with an unread stream and accepts a replacement in
the same slot. The original Linux client then writes to its old port.
The [portable tests](tests.omg) separately deliver delayed data to
a new connection with both ports unchanged and a different sequence
space on IPv4 and IPv6.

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
  children. Claimed sockets remain independent. Revoke the owner to
  release those too. Reading or writing a listening socket directly
  returns `Invalid`.

See the [dual-stack listener lab](../../tests/tcp_linux/accept.md)
for three concurrent Linux clients, data before acceptance and
listener cancellation while the accepted sockets remain live.

## Event loop and readiness

- Call `driver.input` on a frame with the observed scope and a reachable
  interval of 1–3600000 ms. Only matching admitted sockets receive
  data. New connections require the explicit SYN admission path. Deliveries preserve
  UDP boundaries. A packet arriving while the receive slot is full is
  dropped and counted. The first message remains readable.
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

Run `make check-stack/sockets` for native and Psi comparisons. The
[Linux peer lab](../../tests/tcp_linux/sockets.md) uses the same service
to run DNS and HTTP on both families, lose a request, retire grants and
discard late replies on a private TAP link.
