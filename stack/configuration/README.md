# Tentative address admission and routes

`network_configuration` turns a bounded DHCPv4 lease or a decoded IPv6
Router Advertisement into an initial address proposal. It covers the
initial installation and continuous IPv4 refresh in the caller's routing
table. It never configures an interface, transmits traffic, chooses a
trusted network or grants access to another host.

## Driver sequence

1. Admit input on a specific authorized link. Use `proposals.ipv4` with
   a usable [direct DHCP client](../../clients/dhcp) and the explicitly
   allowed on-link server. The lease must supply a contiguous /1 to /30
   mask and a host address. The optional router must be another host in
   that subnet. The minimum supported link MTU here is 576. Supply
   monotonic milliseconds from the DHCP client's clock, which runs in
   whole seconds. Expiry uses the lease deadline, including time spent
   acquiring and probing.
2. Alternatively pass `proposals.ipv6` an all-nodes advertisement decoded
   by [router.omg](../../protocols/ndp), a pinned router and approved
   canonical global or unique-local /64, a caller-chosen nonzero interface
   identifier, scope, MAC and link MTU. Require exactly one matching
   autonomous on-link prefix with a nonzero preferred lifetime no longer
   than its valid lifetime. MTU hints apply only within 1280 through the
   link MTU. A zero router lifetime suppresses the default route.
   Infinite prefix lifetimes become zero deadlines. The link-local router
   is reachable via a /128 host route when a default is installed.
3. Review the resulting address and routes against host policy. For a
   Proposed value, call `probe.begin` on an idle Task with a randomized
   delay in 0–1000 ms. Join the necessary multicast groups before IPv6
   probing. Give every accepted incoming frame to `observe` from the start
   of the delay through the quiet period. Stop on Conflict. Never use or
   answer for a tentative address. Use unique link MACs, since reflected
   frames from the caller's MAC are ignored.
4. At each deadline call `prepare`. If the result is nonempty, send
   exactly its first size bytes on the authorized link. Call `sent`
   synchronously on success. Retry the same probe on failure or abort.
   IPv4 sends three ARP Probes with caller-randomized intervals in
   1000–2000 ms, then listens for 2000 ms. IPv6 sends one DAD solicitation
   and waits the advertised retransmit interval or 1000 ms, whichever
   is larger. The final interval argument is ignored.
5. Once `ready`, recheck the current lease or policy before `install`.
   Reserve three consecutive route IDs in the scope until `withdraw`.
   The first identifies the on-link prefix, the second the optional
   IPv6 router and the third the optional default. A full table, ID
   collision or invalid route leaves the table intact. Router routes
   expire at the earlier of the router and address deadlines. Other
   routes keep their normal longest-prefix and metric precedence.
6. Bind only after Installed. Use the proposal's link and cap binding
   expiration by the valid lifetime. Require `preferred` for new
   connections. Existing ones may continue until validity ends.
   Call `withdraw` on revocation, NAK, expiration or cancellation.
   Invalidate affected bindings and neighbors separately. The provider
   owns those resources and must still check every access.

This is initial admission under RFC 5227 section 2.1 and RFC 4862
sections 5.4–5.5. It does not implement DHCPDECLINE, ARP announcements,
ongoing defense, router solicitation scheduling, DHCPv6, regeneration
of identifiers, multiple router selection or in-place SLAAC updates
(including the two-hour lifetime rule). Router identity checks do not
authenticate advertisements. The provider must enforce ingress policy,
withdraw stale configuration and bound retries and elapsed time.

Run `make check-stack/configuration check-stack/neighbor check-protocols/ndp`.
With Cathedral checked out, `make check-integrations/cathedral` also
checks DHCP acquisition, probe timing, route installation, gateway ARP,
UDP transmission and lease expiration in one deterministic test.

## Continuous IPv4 leases

After conflict checks and installation, `probe.refresh_ipv4` accepts
a newly Bound DHCP client and the approved server. It derives a new
proposal under the original scope and MTU, requires the same MAC and
IPv4 address and checks that both lease intervals cover the current
time. Only an uninterrupted assignment avoids new address probes.
The provider must approve any mask or gateway change. A renewal can
shorten as well as extend the lease.

The replacement stages removal and installation under the original
reserved IDs. A failed update leaves the task and table unchanged.
Call `withdraw` immediately if the old configuration has lost its
authority. A separate [Cathedral lease supervisor](../../integrations/cathedral/lease.omg)
automates this policy for one reservation and two pinned server
identities. It also invalidates old binding generations.
