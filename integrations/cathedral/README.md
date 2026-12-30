# Cathedral provider adapter

This opt-in package requires a sibling Cathedral checkout. It directly uses
Cathedral's `cathedral_network_wire/ethernet.omg` Frame, including its 1514-byte
limit and omission of the FCS. Supply endpoints from the authorized provider
route. The provider still owns grants, quotas, revocation and the physical NIC.
Never take a grant, peer identity or deadline from packet bytes.

To use the HTTP client from an independent user program, [export the
library and reader](../../examples/resources/reader/) into a clean
Cathedral distribution tree. The [export recipe](distribution.mk)
uses a specific Network commit and checks the application without a NIC
driver dependency.

For applications with access to a provider channel, see the
[stream client](streams/). The [two-application guest](../../examples/streams/)
shows how the provider binds independent sockets to those channels.
The [Chat adapter](chat/) connects Cathedral's existing conversation
model to one such datagram grant. [Run both participants](../../examples/streams/chat/)
with a fixed Linux relay or [boot two guests](../../examples/streams/guests/)
on a private link.
[Incoming workers](../../examples/streams/incoming/) use the same
channel calls to serve Linux connections on one approved listener.
The [HTTP client](http/) can fetch several resources on one such socket.

The [standalone transport](../../stack/transport/) owns route, neighbor,
PMTU and transport state. `provider.omg`, `routed.omg` and `stream.omg`
preserve their public names with transparent type aliases. Only the
[frame adapter](adapter.omg) copies buffers across the boundary. Add
`stack/transport` as a direct dependency to your Build when accessing
fields of the aliased types. See the [guest Build](../../examples/cathedral/build.omg).

The adapter composes Network codecs under the untagged fixed-header IPv4 and
IPv6 UDP policies in Cathedral at 3f243d88. Both require known peers, positive
hop count, nonzero ports, matching lengths and a valid nonzero UDP checksum.
IPv4 checks its header checksum and refuses fragments. IPv6 has no extension
headers in this profile. Ethernet padding is outside the IP length. Return
false means discard. On successful decode only expose bytes from offset 42
or 62 through the declared UDP end. Oversized numeric MACs are refused on
encode instead of being truncated to 48 bits.

Run `omega build --compare-tests --build-dir build/cathedral integrations/cathedral/build.omg`
from Network. Tests use the actual Cathedral Frame and an independent packet
fixture. The original Cathedral UDP modules still use retired Omega syntax,
so the adapter has not replaced them in the OS. The OS boot and guest
network lab remain separate acceptance checks.

## Routed UDP channels

[`routed.omg`](routed.omg) composes the frame codecs with scoped routing,
ARP, IPv6 neighbor discovery and correlated ICMP path MTU feedback.
It exchanges real Cathedral `Frame` values in memory. It adds no device
or host networking authority.

- Create a provider-owned `Context` per policy domain. Install approved
  routes in `ctx.routes`. Share `ctx.neighbors` only where the same local
  link credentials and next-hop mapping are authorized. Routes may be
  on-link or via a directly reachable gateway. Every send and receive
  performs a fresh lookup in the binding's scope.
- Create a `Channel` per authorized UDP tuple. `bind` takes a trusted
  local link, remote IP, ports and optional absolute expiry in monotonic
  milliseconds. Zero expiry means no timer. The host must authenticate
  callers, check grants on every operation, enforce quotas and reject
  directed broadcasts. Call `unbind` on revocation or before reusing a
  binding or route ID. If the link itself is revoked, remove its entries
  from the shared neighbor cache too.
- Call `send` with application bytes and a mutable frame. Only `Sent`
  consumes the payload. Enqueue exactly `frame.size` bytes once and
  account for an unsent output as loss. `Resolve` or `Probe` emits a
  control frame. Keep the pending payload with the caller. After a
  multicast or broadcast request, retry at confirmation or the returned
  deadline. A unicast probe allows an immediate retry at the same
  timestamp using the stale mapping. `Waiting` emits nothing. The provider
  owns queue limits and cancellation.
- `TooLarge` reports the current maximum UDP payload before triggering
  discovery. This takes the smaller of the route MTU, the 1500-byte
  Ethernet ceiling and any learned path ceiling, then subtracts IP and
  UDP headers. Successful sends arm ICMP correlation for this channel.
- Call `input` with the channel, an incoming frame, current time and the
  configured reachability interval. `Confirmed` accepts a pending neighbor
  reply. `Reduced` reports a lower payload limit after validating a
  correlated ICMP error. Only `Delivered` identifies an application range
  at `offset` with `size` bytes. Data and errors require the cached MAC of
  the current next hop. Expired entries cannot be refreshed by inbound
  UDP traffic. The profile assumes symmetric link-layer next hops and an
  existing mapping before inbound delivery.

Run `make check-integrations/cathedral check-stack/neighbor` with a
sibling Cathedral checkout. Tests exercise ARP and IPv6 solicitation
through a gateway, delayed probes, route removal during resolution,
expiry, unbinding, payload extraction from padded frames and reductions
from independent Scapy 2.6.1 packet-too-big fixtures for both families.

For initial address selection see [stack/configuration](../../stack/configuration).
`test_dhcp_routes` binds a newly probed lease to a routed channel using
the lease's absolute expiry. The same provider-owned context accepts
IPv6 routes after duplicate address detection. Recheck the lease and
your grants before installation, and unbind on early revocation.

## Routed TCP streams

`stream.omg` uses the same `routed.Context` and `Binding` as UDP. Give
each authorized fixed tuple a fresh `Stream`. Use `open` with the binding,
a caller-selected initial sequence number, listener flag, SACK opt-in and
monotonic milliseconds. A listener is for one known peer, including its
remote port. The provider checks grants on every operation.

- Call `poll` immediately, after each input or application operation and
  at each nonzero deadline. Send only the returned frame size. Resolve,
  Probe and Sent supply one frame to transmit. Poll again immediately
  after Sent or Probe. Waiting and Idle have no frame. The event deadline
  considers binding expiry, route expiry, neighbor refresh and TCP
  timers. During resolution no SYN or retransmission is consumed.
  Untransmitted frames after a successful poll count as loss.
- Provide preselected inbound Ethernet frames to `input`, including
  matching ARP or NDP replies. A passive peer also needs to poll to
  resolve its next hop before accepting incoming SYNs. The host separately
  answers valid ARP and NDP requests for configured addresses. Admission
  requires the current next-hop MAC and a fixed, unfragmented IP header
  with matching addresses. Transport checks include ports, checksum,
  options and sequence acceptance. Ethernet padding is excluded.
  Accepted does not imply new readable data. Reduced reports matched ICMP
  feedback and a smaller MTU.
- `write` copies the accepted prefix into the 4096-byte send ring.
  `read` drains contiguous bytes. Zero with `connection.incoming.closed`
  means EOF while the binding is active. Call `close` to queue an orderly
  FIN. Continue driving both directions, including TIME-WAIT. Drain unread
  bytes on Closed. Release with `discard`, which also drops outstanding
  data. Discard immediately on revoked grants, Inactive, Reset, TimedOut
  or unhandled terminal errors. If a route is lost, the host decides how
  long to await restoration and must bound that wait.
- Each outbound TCP segment records a PMTU quote. A smaller path budget
  restricts subsequent MSS offers and reslices outstanding data without
  advancing cumulative acknowledgment. The reduced cap persists for the
  connection. IPv4 sets DF. No IP fragmentation or offload metadata is
  used. The [windowed endpoint](../../stack/endpoints/tcp_window) documents
  congestion control, close behavior, capacities and unsupported options.

`make check-integrations/cathedral` includes complete IPv4 and IPv6 TCP
handshakes, lost frames, retransmission, Ethernet padding, binding expiry,
and a minimum-MTU ICMP quote forcing immediate TCP resegmentation.

For an opt-in real Linux peer, see the [isolated TAP test](../../tests/tcp_linux).
It drives an HTTP request and response through the same stream API
over both IP families, including loss, a closed receive window and EOF.

## Before a local address exists

`bootstrap.omg` carries DHCPv4, IPv6 router discovery and tentative
address probes over the same untagged Cathedral Frame type. The caller
pins the interface, client MAC and directly attached server or router
addresses before any exchange. This is a bounded setup path, separate
from grants for routed application traffic.

1. Start the [DHCP client](../../clients/dhcp) with an explicit MAC, xid
   and deadline. Call `advance` before events. The client takes seconds,
   while all time arguments to the Frame adapter are milliseconds.
   Call `bootstrap.prepare` for a broadcast discovery, selecting request,
   unicast renewal or broadcast rebinding. The returned generation is
   zero for no output. Otherwise send exactly frame.size bytes and report
   completion to `client.sent` with the generation and future retry time.
2. Pass inbound frames with the observed scope to `bootstrap.receive`.
   It checks server MAC and IP, direct or broadcast destination, ports,
   checksum, lengths and transaction. This profile pins one server even
   while rebinding. Use `proposals.ipv4` for an acknowledged lease.
3. For IPv6, `bootstrap.solicit` emits an RS from the unspecified address.
   `bootstrap.advertise` takes an incoming all-nodes RA, observed scope,
   expected router MAC and IPv6 policy. It verifies the Ethernet
   addresses and checks any source link-layer option against the sender
   before applying the policy. The host schedules solicitations.
4. Follow [address admission](../../stack/configuration). Use
   `bootstrap.probe` to write due probes. Call `probe.sent` only on
   successful transmission. Feed incoming frames to `bootstrap.conflict`
   including during initial and final waits. A conflict stops admission.
   Only install approved, ready assignments. The adapter never starts
   an application connection.

See the [isolated TAP recipe](../../tests/tcp_linux) with `ASSIGN=1`
for a dnsmasq and Linux HTTP interoperability test over both families.

### IPv6 lifetime updates

For a managed /64 follow the [lifetime procedure](../../stack/configuration#continuous-ipv6-lifetimes).
After `lifetimes.start` with the DAD task and `ctx.routes`, call
`slaac.advance` with the same context before each event and at each
nonzero deadline. Feed Router Advertisements to `slaac.receive` with
the observed scope. Only an untagged all-nodes frame matching a pinned
router can change state. The adapter removes a retired gateway's
neighbor binding. Losing the on-link prefix or assignment clears
neighbor entries for that exact local scope, address and MAC.
`slaac.withdraw` performs explicit cleanup. The provider remains
responsible for stopping affected channels and listeners and limiting
new bindings to preferred addresses.

An authorized directly attached IPv6 peer can refresh its neighbor cache
via [`slaac.answer_peer`](slaac.omg). Pass the peer link chosen by the
provider, the observed scope, the incoming frame and monotonic time.
The responder requires a preferred address and a live on-link prefix.
It verifies the solicitation and the peer's source address and MAC.
Success writes an 86-byte advertisement in place. Failure leaves the
frame intact. The provider owns rate limiting, submission and the decision
to authorize a peer. The [guest TAP test](../../examples/sharing/tap.md#ipv6-with-a-linux-router)
evicts a live Linux entry and exercises both refusal and recovery.

## Listening for several TCP clients

[listener.omg](listener.omg) multiplexes four routed streams on one scoped
local address and port. A fresh `Listener` owns all connection storage.
Keep it in provider memory. Each slot has its own TCP state, PMTU history
and 4096-byte send and receive rings. Never use handles as authorization.

1. Call `listen` with a `Policy`. Set the local link, port, per-peer
   slot quota (1–4), positive handshake and idle intervals in milliseconds,
   optional absolute expiry and SACK preference. Half-open and closing
   connections count against both limits. All clocks are monotonic.
2. Use `prime` to resolve a provider-authorized remote IP, even before
   the first SYN. Transmit each returned control frame once and honor
   the returned retry deadline. Supply replies to `input`. The host
   answers ARP or NDP requests and authenticates the scope as for a
   single stream. It must approve the peer IP independently of the frame
   and pass a fresh initial sequence number for each new connection.
   This API permits any nonzero remote port for an approved address.
3. Call `input` with each frame for this listener, including correlated
   ICMP errors. An existing tuple takes priority. A new tuple needs a
   valid SYN and the current next-hop MAC. Only successful admission
   consumes a slot or generation. `Full` means no room for a new SYN
   candidate or no generation numbers left. It does not certify the
   candidate's checksum. Rejected packets receive no reset.
4. Repeatedly call `accept` until the returned handle has generation
   zero. Only established connections can be claimed, once each. Check
   `info` for the remote endpoint, phase, readable count, EOF and
   closure. `read` and `write` return the prefix consumed. Queue an
   orderly FIN with `close` and keep polling. `discard` forcibly releases
   that handle, for example on individual revocation. Call `stop` to
   revoke the entire listener. It preserves the generation counter.
   Scope all handles to the same table instance, invalidate them when
   replacing the table and reset application storage on each accept.
5. Call `poll` after input or application work. Transmit the returned
   frame once and repeat immediately while size is positive. Scheduling
   rotates across slots. A peer without a route or usable mapping cannot
   prevent the other slots from transmitting. The final idle deadline
   includes all slot deadlines. Also poll after route changes. The
   provider owns the output budget and the shared neighbor cache.

`input`, `accept` and `poll` reclaim expired and terminal slots.
A duplicate SYN cannot extend the handshake deadline. Establishment,
new contiguous bytes, an advancing cumulative ACK or a positive
application read renew the idle interval. Polls, duplicate packets and
queued writes alone do not. TCP TIME-WAIT retains the tuple through its
own deadline, including extensions on duplicate FINs. Listener expiry
or explicit revocation takes precedence. Closed connections with unread
bytes remain readable until drained or expired. Use `active`,
`high_water`, `closed`, `reset` and `expired` to observe occupancy and
automatic cleanup. This bounded listener has no SYN cookies, automatic
grant policy, wildcard local address or public network qualification.

Run `make check-integrations/cathedral` with the sibling checkout.
[listener_tests.omg](listener_tests.omg) exercises both IP families,
same-port clients on different addresses, checksum and length rejection,
quota and table exhaustion, round-robin scheduling, independent buffers,
expiry, stale handles, tuple reuse and TIME-WAIT. The
[Linux listener lab](../../tests/tcp_linux/listener.md) tests real TCP
clients and the HTTP parser on an isolated TAP.

## Maintaining a DHCPv4 reservation

[lease.omg](lease.omg) combines the direct DHCP client, conflict probes
and transactional route changes. It handles one reserved IPv4 address
on a single authorized scope. The primary and optional alternate each
have a pinned server MAC and IP and a permitted router address. Use a
zero router to omit the default route. Leave the alternate address zero
to disable failover. The provider must reserve the three consecutive
route IDs, own the associated gateway mapping and validate the policy.
Server identity matching provides no cryptographic authentication.

1. Give `lease.begin` the policy, a fresh transaction ID, current time
   and acquisition deadline. All times at this API are milliseconds.
   The embedded DHCP client uses whole seconds. Its absolute acquisition
   deadline rounds down.
2. Call `lease.advance` before input and application work, especially
   at deadline ties, with fresh entropy for the next transaction.
   Deliver incoming frames to `lease.receive` with the observed scope
   and a randomized 0–1000 ms initial probe delay. Keep answering ARP
   for an installed address. Do not answer during probes. An assignment
   that reaches renewal before admission is abandoned.
   For a directly attached DHCP peer, `lease.answer_server` can
   replace an eligible request in place with a 42-byte reply. Supply
   the observed scope, current generation and time. Refusal leaves the
   input intact. A rebind retires the previous peer. The provider still
   owns authorization, rate limiting and transmit completion. See the
   [Linux neighbor eviction test](../../examples/sharing/tap.md).
3. Call `bootstrap.prepare` with the embedded client and
   `owner.server` and report successful or failed sends to
   `client.sent` as for initial acquisition. Also call `bootstrap.probe`
   with the embedded task and report completed probes to `probe.sent`.
   The caller owns retry, jitter and timer scheduling. Wake for the
   earliest acquisition, probe, retry, T1, T2 or expiry deadline.
4. On Installed, Renewed or Rebound, recheck authorization and bind
   using `task.proposal.link` and the new expiry. Save `generation`.
   Require `lease.current` with that generation before every dependent
   operation. A successful refresh preserves the address while retiring
   the previous generation. The host must retire or reauthorize its
   own channels and invalidate dependent DNS state. DNS addresses from
   the lease confer no permission.
5. T1 renews only with the current owner. T2 broadcasts with the same
   transaction ID. Only during rebinding may the alternate take over.
   A valid ownership change atomically installs the new routes and
   removes the prior gateway's neighbor entry. Rebound indicates that
   change. Renewed keeps the same owner. The old lease stays usable
   during retry up to its expiration.
6. A NAK, conflict, expiry, disallowed assignment or failed installation
   stops the supervisor and withdraws installed routes. Use `cancel`
   on revocation. Check `running` before preparing another frame. The
   host must stop all dependent operations and invalidate any remaining
   link-scoped resources. A new acquisition starts with fresh probes.

`make check-integrations/cathedral check-stack/configuration` covers
unknown and premature alternate replies, stale generations, gateway
cache removal, route rollback and revocation. See the
[Linux failover lab](../../tests/tcp_linux/leases.md) for a live
renewal, server replacement, off-link DNS and expiration.

## One request per grant

[The Cathedral guest client](../../examples/cathedral/) shows how a
device-free supervisor and a separate provider use the
[socket service](../../stack/sockets/) for larger replies with
per-page acknowledgments.

For short operations, [exchange.omg](exchange.omg) drives a routed UDP
datagram or a TCP stream from an owned request through a single response.
Both must be nonempty and fit in 1200 bytes, the size of one Cathedral
broker message. No device or host services are required.

1. Check the caller's grant and route, then call `begin` on a fresh
   `Operation` with a trusted `Binding`, transport, payload, initial TCP
   sequence and monotonic milliseconds. Set `binding.expires` to the
   earliest applicable deadline. Zero is refused. An active or uncollected
   exchange cannot be replaced. Each slot reserves a stream, even for UDP.
2. While `active`, drive `poll` and `input` as for the underlying stream.
   Poll immediately after every input and every Resolve, Probe or Sent.
   Each of those events supplies one frame. Wait for input or a nonzero
   deadline on Idle or Waiting. The host handles local ARP and NDP requests,
   validates the generation of the current lease and rechecks authorization.
   Call `cancel` immediately on revocation, including after completion.
3. UDP accepts the first nonempty matching datagram after sending once.
   A correlated MTU reduction ends the operation. The caller validates
   application identity, transaction and content. TCP opens actively,
   handles retransmission and PMTU changes, and expects the peer to close
   after its response. Byte 1201, empty EOF or early data fails closed.
   No partial TCP data is delivered. Use the underlying stream for a
   persistent connection, half-close protocol or incremental consumption.
4. On `Phase::Complete`, call `take` before expiry to consume the bytes
   once. A small output slice returns zero and allows another attempt.
   The deadline wins ties even with a staged response. On `Phase::Failed`
   inspect `status` for the reason. Failure, cancellation and successful
   collection discard the stream, clear the staging area and allow reuse.

The [in-memory tests](exchange_tests.omg) cover route loss, ARP, early
and misaddressed responses, cancellation, expiry, a lost TCP request,
three response segments filling the broker slot, overflow and empty EOF.
