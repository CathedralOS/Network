# DHCPv6 client (RFC 8415)

Pure, formally verified (`reaches none`) RFC 8415 stateful DHCPv6 client state
machine and wire codec. All clocks, transaction IDs, and DUID-LL inputs are
explicitly caller-supplied.

| File | Responsibility |
| --- | --- |
| [wire.omg](wire.omg) | Bounded TLV decoder & encoder for SOLICIT/ADVERTISE/REQUEST/RENEW/REBIND/REPLY/RELEASE, DUID-LL, IA_NA, IAADDR, ORO, ELAPSED_TIME, STATUS_CODE, and DNS_SERVERS |
| [client.omg](client.omg) | Stateful SARR, T1 Renew, T2 Rebind, Release, lease expiry, and fail-closed validation |
| [tests.omg](tests.omg) | Native+Psi tests for SARR lifecycle, Renew/Rebind/Release, and refusal of bad XID, non-zero StatusCode, invalid lifetimes, and backward clocks |

Run `make check-clients/dhcpv6` and `omega --check --verify clients/dhcpv6/build.omg`.
