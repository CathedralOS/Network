# IGMP and MLD multicast membership

Pure, formally verified (`reaches none`) IGMPv2/v3 (RFC 2236/3376) and
MLDv1/v2 (RFC 2710/3810) wire codecs, Ethernet multicast MAC mappers
(RFC 1112 / RFC 2464), and caller-sized host group membership state machine.

| File | Responsibility |
| --- | --- |
| [wire.omg](wire.omg) | IGMPv2/v3 and MLDv1/v2 encoders/decoders with RFC 1071 / ICMPv6 checksum verification, floating-point Max Resp Code decoding, and IPv4/IPv6 multicast MAC mapping |
| [groups.omg](groups.omg) | Caller-sized group membership table (`join_ipv4/6`, `leave_ipv4/6`, General/Group-Specific Queries, peer-report suppression, and explicit deadline `poll`) |
| [tests.omg](tests.omg) | Native+Psi tests covering MAC mapping, checksum round-trips, corruption refusal, and full IGMP/MLD lifecycles |

Run `make check-stack/multicast` and `omega --check --verify stack/multicast/build.omg`.
