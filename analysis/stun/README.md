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
parsing of the Binding profile. The packet host passes unsupported methods to the [TURN observer](relay.omg).
Other methods and unsupported required attributes retain the header with
an unsupported status.
Length mismatch is invalid. A short capture can still retain the type,
length, cookie and complete transaction ID. A bad fingerprint is invalid
and retains its raw value and failed status. No integrity or credential
checks are made. A fingerprint provides no authentication.

Run `make check-analysis/stun` at the repository root. Tests cover
truncated evidence, optional attribute padding, unsupported attributes,
a broken fingerprint and port sharing. See
[the TShark comparison](../../tests/differential/) for dual-stack mapping,
errors, exact transaction IDs, typed address filters and tree offsets.

## TURN

UDP 3478 remains a STUN layer. Select messages by `stun.type`. The packet
host checks the cookie and declared length before trying Allocate, Refresh,
CreatePermission, ChannelBind, Send or Data. A separate range carries the
following decoded attributes, alongside the original STUN ID, mapped
address, error and fingerprint fields.

| IDs | Name | Meaning |
| --- | --- | --- |
| 380–384 | turn.relayed | family, port, ipv4, ipv6.high, ipv6.low |
| 385–389 | turn.peer | same fields on each XOR-PEER-ADDRESS |
| 390 | turn.lifetime | seconds, including zero for deletion |
| 391 | turn.requested_family | 1 for IPv4 or 2 for IPv6, absent for the default |
| 392 | turn.transport | IP protocol number |
| 393 | turn.data_length | size in bytes, span points at the length word |
| 394 | turn.channel | RFC 8656 channel number in a control message |

```sh
make -f tests/differential/Makefile turn
build/inspect/inspect build/differential/turn.pcap --tsv turn.peer.port,turn.data_length --where 'turn.peer.ipv6=::1 && turn.data_length'
build/inspect/inspect build/differential/turn.pcap --tsv stun.mapped.port,turn.relayed.port --where 'turn.relayed.ipv6=::/64 && stun.mapped.ipv4=127.0.0.0/8'
```

The IPv6 aliases are filter-only. Project their numeric halves to TSV.
The first command assumes `make inspect` has built the tool.

This is passive framing evidence. A complete observation does not attest
to required method semantics, integrity, peer permission or an installed
allocation. The parser inspects up to 32 attributes within 4096 bytes
and admits 16 common and 16 additional observations, subject to the
overall packet budget. Repeated peer addresses are in wire order. Invalid
lengths, bad fingerprints and exhausted limits withhold all decoded
attributes. Unsupported required attributes retain just the header.
The packet classifier leaves ChannelData opaque. No user, realm,
nonce, key, MAC or DATA content is added to this field set. The original
capture still contains these bytes where transmitted.

## Relate UDP transactions and channels

For a known service port, pass the UDP payload length and captured
bytes to [events.read](events.omg). Feed its numbered `Message` to
[timeline.observe](timeline.omg) with a nonzero packet number and
flow identifier. Keep IDs unique across interfaces, VLANs and sections.
Use a fresh zeroed Timeline per scan. For a timed capture supply raw
ticks and the interface tick count for 600 seconds. Zero channel ticks
means the lifetime exceeds every representable interval. The numbered
`Evidence` records a transaction match or a link to an earlier bind.
`Status.Limit` is sticky. The [inspector guide](../../tools/inspect/guides/turn.md)
explains late replies, missing clocks, pressure and comparison to TShark.
