# Live DHCPv6 peer integration test (`clients/dhcpv6` <-> `dnsmasq`)

Builds a 100% static pure-Omega executable (`dhcpv6_peer`, zero C FFI) that drives
the formally verified RFC 8415 stateful client in [`clients/dhcpv6`](../../clients/dhcpv6/)
over real kernel IPv6 link-local/multicast UDP (`fe80::ff:fe00:22%dh6-cli`:546 <-> `[ff02::1:2]:547`)
against a live isolated `dnsmasq` DHCPv6 server on a private `veth` pair inside
`unshare --user --map-root-user --net`.

## What it proves
1. Full stateful DHCPv6 lifecycle against live `dnsmasq`:
   `SOLICIT (1) -> ADVERTISE (2) -> REQUEST (3) -> REPLY (7, BOUND) -> T1 RENEW (5) -> REPLY (7, renewed) -> RELEASE (8) -> REPLY (7, IDLE)`.
2. In-flight adversarial refusals on the live server `ADVERTISE`: backward clock (`EV_CLOCK`), flipped XID (`EV_IGNORED`), and appended non-zero `OPT_STATUS_CODE = NoAddrsAvail` (`EV_REJECTED`) leave client phase untouched.
3. Assigned `IAADDR` falls inside `fd00:db8::100..fd00:db8::200`, `DNS_SERVERS` equals `fd00:db8::53`, T1 renewal strictly extends `valid_deadline`, and `RELEASE` deactivates the lease.
4. Independent TShark verification (`-o udp.check_checksum:TRUE`) confirms all 8 packets have valid RFC 8200 UDP checksums, exact message sequence `1,2,3,7,5,7,8,7`, assigned `dhcpv6.iaaddr.ip`, and `dhcpv6.dns_servers`.

## Reproduce
```bash
make -f tests/dhcpv6_peer/Makefile check
```
