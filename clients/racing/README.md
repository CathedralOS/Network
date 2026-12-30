# Dual-stack connection scheduling

`network_racing` implements the connection-attempt portion of Happy
Eyeballs v2 for a pre-resolved service. It owns no sockets, clock or
network authority. The [hosted adapter](../../hosted/racing) drives real
nonblocking TCP attempts.

Pass `race.begin` one to sixteen authorized candidates on the same
nonzero port, a preferred family (4 or 6), stagger delay (10–2,000 ms,
typically 250), monotonic time and an exclusive absolute deadline.
All times are milliseconds. Sort addresses within each family according
to local source and destination preferences first. Supply network-order
octets, zero-extending IPv4 to sixteen bytes, and a nonzero IPv6 scope
only for link-local addresses. Use literal IPv4 in place of mapped IPv6.

Call `race.valid` to check one candidate without starting a race.
Each grant is a nonzero caller-attested key for an authorized endpoint.
The browser or service broker validates every address and owns revocation.
Never deserialize candidates or a Race from an untrusted request.
Invalid inputs reject the whole set. Duplicate endpoints retain the first
grant. Alternation starts with the preferred family when available, then
continues in family order when the other list runs out.

* `take` reserves an attempt and returns its index in the reordered entries,
  or NONE. Start that connection only if the grant is still valid. Two
  attempts may be active. While one is pending the next becomes eligible
  after the delay. A definitive error immediately releases a slot.
* `finish` accepts an active index, its grant, current time and success
  flag. The first accepted success chooses `winner`. A stale callback,
  revoked race or mismatched grant cannot choose another winner.
* `tick` checks deadline and clock monotonicity. `wait_ms` bounds the
  next sleep by the caller's cap, deadline and stagger. On revocation
  call `cancel`. Once terminal, close every remaining `live` attempt.
  Never reuse state for pending callbacks from another race.

A successful TCP connection conveys no authenticated peer identity.
The consumer validates TLS and policy for the selected service. DNS,
incremental answer arrival, source selection and address synthesis
remain outside this scheduler. Run `make check-clients/racing` for
native/Psi coverage.
