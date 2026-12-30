# Scoped static routing

Use `{network_routing}/table.omg` to choose a next hop from up to 32
IPv4 or IPv6 routes. Scope is a nonzero provider-selected link and
policy domain. Lookups never cross scopes. Supply caller-controlled
monotonic milliseconds and use a separate table for unrelated domains.

1. Start with a zero-initialized Table. Derive the canonical prefix with
   `network(address, bits)`. Invalid widths yield version zero. A default
   route has an all-zero prefix of the desired family and zero bits.
2. Install an OnLink, Gateway or Reject Route with `put`. Use a nonzero
   ID unique within its scope. Reusing the same ID and scope updates the
   entry after validation. Zero expires means no time limit. Full tables
   refuse new routes unless an entry has expired.
3. Call `lookup(@table, scope, destination, now)`. Longest prefix wins,
   followed by lowest metric, explicit rejection and lowest ID. A gateway
   needs a winning OnLink route for the gateway address in the same
   scope. An unavailable gateway fails closed. There is no fallback to a
   less-specific route. The result takes the smaller MTU and earliest
   finite expiry of the chosen routes.
4. Only a Ready result supplies a next_hop. Pass that address with the
   corresponding link to [neighbor resolution](../neighbor/README.md).
   Keep the original destination for the IP header. Revalidate routes
   before use, including after ARP or neighbor resolution. A route
   decision conveys no grant. Call `remove` on revocation.

For an explicitly approved pair of default gateways,
`alternate(@table, scope, destination, primary_id, secondary_id, now)`
returns the second only when the live primary wins and omitting just
that entry makes the secondary win. Both must have different next hops
and valid direct routes. A more specific route, a rejection between the
two metrics, a third candidate ahead of the secondary or an expired
entry prevents substitution. Ordinary `lookup` remains unchanged.
The [transport policy](../transport/#two-ipv6-default-routers) decides
when an alternate may be tried.

The table handles directed unicast routing only. The provider still owns
link configuration, directed broadcast checks, source-address selection,
path MTU decisions, grant enforcement and admission of DHCP or other
configuration. It never installs received routes automatically.

Run `make check-stack/routing` to exercise partial-byte prefixes, default
and exact routes, scoped denial, ties, expiry, direct gateway resolution
through simulated ARP, invalid updates and capacity.
