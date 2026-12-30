# Probe a missing TCP tail

This test uses the [short-response station](recovery.md) and the
[opt-in tail probe](../../stack/endpoints/tcp_window/#probe-the-last-data-segment).
The Omega client writes 1,313 bytes. Linux acknowledges the first
two segments, leaving a 265-byte segment with sequence range
[1033, 1298). The last segment has no later data to trigger SACK.
A second Linux client exchanges an independent 1,313-byte echo
through the same Omega socket service.

## Read the captures

```sh
make inspect
make -f tests/tcp_linux/timestamps.mk replay
build/inspect/inspect tests/tcp_linux/duplicate-6.pcap --tcp --tsv tcp.options.sack.dsack_le,tcp.options.sack.dsack_re --where tcp.options.sack.dsack
```

| Profile | IPv4 packets | IPv6 packets | Omega driver events |
| --- | --- | --- | --- |
| `probe` | [9 → 28](probe-4.pcap) | [10 → 29](probe-6.pcap) | One tail probe, zero retries |
| `fallback` | [9 → 28 → 29](fallback-4.pcap) | [10 → 29 → 30](fallback-6.pcap) | One tail probe, then one ordinary retry |
| `duplicate` | [9 → 29 → 30](duplicate-4.pcap) | [10 → 30 → 31](duplicate-6.pcap) | One tail probe, then an exact Linux duplicate SACK, zero retries |

- In `probe` the Linux firewall drops the original after capture.
  The probe repeats all 265 bytes once. The ordinary retransmission
  timer does not fire.
- In `fallback` two matching rules drop the original and the probe.
  The regular retransmission still occurs about one second after the
  first transmission. The capture contains 530 repeated Omega bytes.
- In `duplicate` the Linux firewall passes both copies. The station
  ignores up to four empty ACKs for the complete request before the
  probe. The Linux echo process delays its reply for 700 ms to keep
  those ACKs separate from application data. Linux reports duplicate
  delivery of exactly [1033, 1298). The station counts this report
  separately from congestion loss.

The [station](timestamps.omg) verifies event flags, per-socket counts,
byte-for-byte echoes, both orderly closures and zero remaining active
sockets. A repeated payload on the wire alone cannot identify which
local timer caused it. The [replay checks](timestamps.awk) verify TCP
fields, timestamp echoes, payloads, relative timing and DSACK ranges.
The [launcher](timestamps.mk) compares raw rows with TShark and checks
the inspector's TCP analysis against the raw DSACK edges.

The IPv6 duplicate run also shows Linux repeating its last 265 echo
bytes at packets 34 and 35 before receiving an ACK. The first replay
check rejected that trace. Replay now counts peer repeats separately
and requires identical bytes, flags and segment boundaries at an
unacknowledged sequence. The application received the echo once.

## Reproduce

Use the [isolated TAP prerequisites](timestamps.md#record-new-evidence).
Linux duplicate SACK must be enabled for `duplicate`. Run as a regular
user with a fresh private namespace per test. From the repository root
after building the inspector, run

```sh
make -f tests/tcp_linux/timestamps.mk run PROFILE=probe IP_VERSION=4
make -f tests/tcp_linux/timestamps.mk run PROFILE=fallback IP_VERSION=6
make -f tests/tcp_linux/timestamps.mk run PROFILE=duplicate IP_VERSION=6
make -f tests/tcp_linux/timestamps.mk compare
```

The last target exercises all eight profiles over both IP families.
Each prints its own evidence directory and station status. To repeat
the TShark comparison alone, run

```sh
make -f tests/tcp_linux/timestamps.mk verify PROFILE=duplicate IP_VERSION=6 CAPTURE=tests/tcp_linux/duplicate-6.pcap
```

## Observed timing

[Three rounds per profile and family](tail.tsv) used Network
`3a169768ef19707cdc3b0edc6f0b7d49e9ba232a` with Omega `b74e435` on
x86-64 Linux 6.18.64, socat 1.8.0.3 and TShark 4.4.19. Captures
come from round 1 except for IPv6 duplicate delivery from round 2.
The machine was shared. The figures measure TAP intervals on this
fixture, including local scheduling.

| Profile | IPv4 median probe delay | IPv6 median probe delay |
| --- | ---: | ---: |
| Last segment dropped | 201.97 ms | 202.03 ms |
| Original and probe dropped | 202.34 ms | 202.31 ms |
| Original delivered, ACK ignored | 202.19 ms | 202.36 ms |

Across both families, timeout after a lost probe took 999.73–1,009.63
ms from the original. [Endpoint tests](../../stack/endpoints/tcp_window/tail_tests.omg)
cover exact clock boundaries and ambiguous ACKs.
[Socket tests](../../stack/sockets/tests.omg) cover revocation and
grant expiry before transmission.
