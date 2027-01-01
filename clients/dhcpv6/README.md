# DHCPv6 client (RFC 8415)

Pure, formally verified (`reaches none`) RFC 8415 stateful DHCPv6 client state
machine and wire codec. All clocks, transaction IDs, and DUID-LL inputs are
explicitly caller-supplied.

| File | Responsibility |
| --- | --- |
| [wire.omg](wire.omg) | Bounded TLV decoder & encoder for SOLICIT/ADVERTISE/REQUEST/RENEW/REBIND/REPLY/RELEASE, DUID-LL, IA_NA, IAADDR (with nested IAADDR StatusCode), ORO, ELAPSED_TIME, STATUS_CODE, and DNS_SERVERS, with type-level `Duid` (`length <= 64`) and `DecodedMessage` (`dns_count <= 4`) invariants and proved 24-bit XID bounds |
| [client.omg](client.omg) | Stateful SARR, T1 Renew, T2 Rebind, Release, lease expiry, and formally verified monotonic-clock, non-mutation-on-refusal, ordered lease deadlines (`t1 <= t2 <= valid`, `preferred <= valid`), and lease-deactivation contracts |
| [tests.omg](tests.omg) | Native+Psi tests for SARR lifecycle, Renew/Rebind/Release, and refusal of bad XID, non-zero StatusCode, invalid lifetimes, and backward clocks |

Run `make check-clients/dhcpv6`, `omega --check --verify clients/dhcpv6/build.omg`,
and live `dnsmasq` + TShark interoperability via `make -f tests/dhcpv6_peer/Makefile check`.
