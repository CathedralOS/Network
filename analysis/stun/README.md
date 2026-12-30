# STUN packet evidence

`{network_stun_observe}/observe.omg` connects the
[Binding wire reader](../../protocols/stun/) to the
[UDP observation contract](../dissector/). It receives one captured
payload at a time. The [profile selection](../packet/profiles.omg) uses
UDP port 3478, the two leading zero bits and the modern magic cookie.
It declines legacy traffic, TURN channel data and prefixes shorter than
eight bytes. A signature takes precedence over a port-only NTP guess.

| IDs | Fields | Interpretation |
| --- | --- | --- |
| 220–222 | stun.type, stun.length, stun.cookie | Message type, attribute byte length and magic cookie |
| 223–224 | stun.id.high, stun.id.low | Transaction ID as a 32-bit high word and 64-bit low word |
| 225–227 | stun.mapped.family, stun.mapped.port, stun.mapped.ipv4 | Decoded family, port and IPv4 address |
| 228–229 | stun.mapped.ipv6.high, stun.mapped.ipv6.low | Decoded IPv6 address in network order |
| 230–231 | stun.error.class, stun.error.number | Error code is 100 times class plus number |
| 232–233 | stun.fingerprint, stun.fingerprint_valid | Raw fingerprint and framing check result when present |

The evidence spans point to the original encoded bytes, including for the
decoded mapping. The wire reader supplies the mapped or error value offset
after attribute padding. The adapter emits these fields only on successful
parsing of the Binding profile. Other recognized methods and required
unsupported attributes keep the header with an unsupported status.
Length mismatch is invalid. A short capture can still retain the type,
length, cookie and complete transaction ID. A bad fingerprint is invalid
and retains its raw value and failed status. No integrity or credential
checks are made. A fingerprint provides no authentication.

Run `make check-analysis/stun` at the repository root. Tests cover
truncated evidence, optional attribute padding, unsupported attributes,
a broken fingerprint and port sharing. See
[the TShark comparison](../../tests/differential/) for dual-stack mapping,
errors, exact transaction IDs, typed address filters and tree offsets.
