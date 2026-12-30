# Direct-link DHCPv4 client

This pure Omega state machine handles discovery, request, ACK or NAK,
renewal, rebinding, expiration and cancellation. It takes monotonic seconds,
caller-chosen transaction IDs and explicit send results. All testing is
in memory. No grant or route changes occur.

1. Start a zero-initialized Client with `begin`. Provide the Ethernet MAC,
   fresh transaction ID, current time and absolute acquisition deadline.
2. Call `advance` before other events, including at deadline ties. Supply
   fresh entropy for the next transaction when crossing out of Bound.
3. Call `prepare` with at least 300 output bytes. A zero length means
   no send. Otherwise hand the returned prefix once to an authorized
   destination on UDP port 67 from port 68. Use the generation when
   reporting success or refusal via `sent`. Pick a future jittered
   retransmission time on success. On refusal, schedule a retry no
   earlier than now. Each phase permits eight successful sends.
4. Check the provider grant, peer, link, addresses, port pair and UDP
   integrity before `receive`. Pass the observed server IPv4 address
   and exact UDP payload. The client accepts the first eligible offer.
   An accepted offer makes the REQUEST immediately eligible to prepare.
   Rebinding permits a different authorized server. Relays are excluded.
5. Check `usable` before consulting the lease. Validate settings and
   check for conflicts before installing them. Cancel on revocation.
   Withdraw configuration on rejection, cancellation or expiry.

Wake for the earliest applicable retry_at, acquisition deadline, renewal,
rebind or expiry. Lease time starts at the first successful request in a
phase. Finite leases require 0 < T1 < T2 < lifetime. Defaults are half and
seven eighths rounded down. A 0xffffffff lifetime is permanent. Address
conflict probes, DECLINE and RELEASE transmission, persistence, multiple
offer ranking and host retry policy are outside this profile.

Run `omega build --compare-tests --build-dir build/dhcp-client clients/dhcp/build.omg`.
The simulations cover acquisition, unicast renewal, broadcast rebinding,
stale completions, backpressure, retransmission, expiry, unrelated replies,
malformed deadlines, NAK and timeout.
