# Cathedral provider adapter

This opt-in package requires a sibling Cathedral checkout. It directly uses
Cathedral's `cathedral_network_wire/ethernet.omg` Frame, including its 1514-byte
limit and omission of the FCS. Supply endpoints from the authorized provider
route. The provider still owns grants, quotas, revocation and the physical NIC.
Never take a grant, peer identity or deadline from packet bytes.

The adapter composes Network codecs under the untagged fixed-header IPv4 and
IPv6 UDP policies in Cathedral at a7e77ec6. Both require known peers, positive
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
  used. The [windowed endpoint](../../endpoints/tcp_window) documents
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
