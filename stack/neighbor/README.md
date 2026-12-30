# Direct-link neighbor cache

Use `frames.omg` and `cache.omg` with a provider-selected link and next-hop
IP address. The package builds and validates untagged Ethernet frames in
memory. It opens no socket, starts no timer and changes no routes.

1. Supply a nonzero scope, local unicast MAC and IP in a Link. Resolve a
   different authorized on-link address of the same family. The key
   includes those local credentials as well as the peer address.
2. Call `resolve(@mutable table, link, peer, now_ms)` for a zeroed Table.
   Resolve returns an ARP broadcast or an IPv6 solicited-node multicast.
   Send only the first frame.size bytes once. Frames exclude padding and
   FCS. Treat an untransmitted frame as lost.
3. The optional `answer` helper models a peer on the same link. It
   answers only a matching solicitation for its configured address.
   Pass received bytes and a provider-selected reachable interval to
   `receive`. Only a correlated response before the active deadline can
   confirm a mapping. The interval is in milliseconds, 1 through 3600000.
   Initial IPv6 resolution requires the target link-layer address option.
   A solicited reply during a unicast reachability probe can omit it
   (RFC 4861 sections 4.4 and 7.2.5). The Ethernet source must still
   match the cached MAC, as must the option if present.
4. Revisit unresolved entries at their deadlines using monotonic time.
   Three tries one second apart precede failure. A Confirmed lookup
   returns a MAC until its deadline. On first use after expiration, Stale
   allows five seconds before unicast probes. Stale and Probe actions
   retain a usable MAC during verification. A Failed action invalidates
   it. Always check status before using any address.
5. Call `remove` to release an entry when a binding or route is revoked
   or no longer used. Use `remove_link` to revoke all entries with the
   same local scope, IP and MAC. The 16 slots have no implicit eviction. Full is
   a refusal, never an instruction to bypass policy.

This is a direct Ethernet subset of RFC 826 and RFC 4861 sections 7.2–7.3.
ARP and IPv6 share the same bounded retry policy. No proxy replies,
unsolicited updates, router advertisements, ongoing address defense,
queued application traffic or link-layer authentication. A changed MAC
during probing requires re-resolution. Interface admission, rate limiting,
randomized reachability intervals and address ownership remain host policy.

Run `make check-stack/neighbor` for ARP and IPv6 frame exchanges, unicast
refresh, scope isolation, capacity, rejection and loss.

For inbound traffic, `usable(@table, link, peer, now_ms)` returns a
confirmed or currently usable stale MAC before the current deadline.
It returns zero on a miss, an incomplete mapping or an expired deadline.
It never starts a probe, refreshes the entry or advances its phase.

`probe` emits an ARP Probe or IPv6 DAD Neighbor Solicitation for a
tentative address. Use `conflicts` on inbound frames during admission.
It ignores reflected traffic from our MAC and flags competing probes,
IPv4 claims and matching Neighbor Advertisements. Callers must supply
only frames accepted by their link and scope. Unique MACs are required.
For configured addresses only, `answer` also replies to such probes.
The IPv6 advertisement goes to all nodes with the solicited bit clear.
Neither probing nor answering installs a cache entry.
