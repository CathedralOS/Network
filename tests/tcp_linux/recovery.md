# Repair a short TCP response

If a sender only has three segments in flight, losing the first may
produce two duplicate ACKs. The usual fast retransmit threshold is
three. In this isolated Linux test the default sender waits about a
second. The [opt-in sender](../../stack/endpoints/tcp_window/#recover-a-short-flight)
uses the exact reported SACK range and a reordering guard to retry
that first segment in about 44 ms.

## Replay the evidence

```sh
make inspect
make -f tests/tcp_linux/timestamps.mk replay
build/inspect/inspect tests/tcp_linux/repair-4.pcap --tsv frame.time_epoch,tcp.seq,tcp.ack,tcp.options.sack_left,tcp.options.sack_right --where 'tcp.port=49161'
```

Each [station](timestamps.omg) drives two sockets through the
[service API](../../stack/sockets/#repair-a-lost-short-response).
The Omega client sends 1,313 bytes in segments of 524, 524 and 265
bytes unless the case specifies a larger request. An independent
Linux client also sends 1,313 bytes to an Omega listener. Both
exchanges require exact echoes, both FINs and both final ACKs, then
zero active sockets. The guarded sender is enabled only on the Omega
client and only outside the default case.

| Scenario | IPv4 | IPv6 | Expected behavior |
| --- | --- | --- | --- |
| Default | [5 → 28](timestamps-4.pcap) | [6 → 30](timestamps-6.pcap) | Linux drops the first data segment. Two SACK reports precede the normal timeout. |
| Early repair | [5 → 10](repair-4.pcap) | [6 → 29](repair-6.pcap) | The same drop triggers one guarded repair of the 524 missing bytes. |
| Reordering | [8 → 9](reorder-4.pcap) | [9 → 10](reorder-6.pcap) | The station holds the original first segment off the TAP until 10 ms after processing the full suffix report. Linux accepts the original. No bytes repeat. |
| Tail loss | [9 → 28](tail-4.pcap) | [10 → 29](tail-6.pcap) | Linux drops the last 265 bytes. There is no SACK evidence and the normal timeout repairs the loss. |
| Full ring | [5 → 12](wide-4.pcap) | [6 → 13](wide-6.pcap) | A 4,096-byte request fills the transmit ring. The first flight has four segments. Three duplicate ACKs trigger normal fast retransmit. |

Numbers link the original send to the retransmission. For reordering
they link the full suffix report to the delayed original. On IPv4
early repair, packet 9 reports raw SACK edges 509 and 1,298. Those
cover all data through the send edge except the first 524 bytes
beginning at sequence 4,294,967,281. This comparison crosses 32-bit
sequence wrap. A SACK cannot release the stored bytes.

## Repeat both families

Use the [timestamp lab prerequisites](timestamps.md#record-new-evidence).
Run as a regular user with private user, PID and network namespaces.
The [launcher](timestamps.mk) also runs [three tail probe scenarios](tail.md).
It creates a fresh isolated TAP for each
case, limits it to 25 seconds and 256 records and compares the
inspector against raw TShark fields on every TCP packet. The firewall
drop occurs after capture. Reordering uses no drop rule. Each run
prints its evidence directory and Bash process times.

```sh
make -f tests/tcp_linux/timestamps.mk compare
make -f tests/tcp_linux/timestamps.mk run PROFILE=repair IP_VERSION=6
```

The [row checks](timestamps.awk) require the specified repair,
sequence coverage, exact bytes, checked TCP headers, timestamps and
peer echoes. The station separately verifies the armed, canceled and
repair counters. Deleting the indicated action packet fails replay.
Using the default trace as evidence for an early repair also fails.
Scheduler stalls can affect the guard interval in live tests. The
[endpoint tests](../../stack/endpoints/tcp_window/early_tests.omg)
use exact millisecond boundaries.

## Local measurements

Three runs per case per family used Network
`26673c0cb0a42ff8624213e683fcb5f3dc65f74c`, Omega `b74e435`,
Linux x86-64 6.18.64, socat 1.8.0.3 and TShark 4.4.19.
[Raw observations](recovery.tsv) include delay, unique and repeated
bytes, bare Linux FIN repeats and process times. The four new capture
pairs come from run 1. The two [default captures](timestamps.md)
retain their earlier build and packet numbers. The default timings
below use fresh runs on the same build as the other scenarios.

| Scenario | IPv4 delay in ms, median (range) | IPv6 delay in ms, median (range) | Median station CPU in ms, IPv4 / IPv6 |
| --- | ---: | ---: | ---: |
| Default | 999.85 (999.73–1,000.32) | 1,000.19 (999.72–1,002.37) | 22 / 21 |
| Early repair | 43.44 (42.69–48.69) | 43.64 (42.56–63.99) | 4 / 4 |
| Reordering | 25.62 (11.49–33.08) | 10.84 (10.72–11.72) | 4 / 4 |
| Tail loss | 1,000.34 (999.15–1,001.01) | 1,000.41 (999.85–1,000.65) | 20 / 23 |
| Full ring | 4.46 (4.43–4.57) | 4.50 (4.47–5.71) | 4 / 5 |

Delay is the TAP interval between the two indicated events. Bash
CPU time is the station's user and system time, rounded to milliseconds.
The station wakes every millisecond while waiting, so a shorter wait
also reduces polling. Wall time includes a two-second setup pause and
1.2 seconds for capture drain. Scheduling varied on this shared host.
These values characterize a local fixture. They do not predict CPU
usage for a parked application or delays on another network.

In an extra comparison after these measurements, one IPv6 full-ring
station exited after the fifth original segment and the shell timed
out waiting for the Linux client. The capture ended before its second
connection started. The cause was not established. The launcher now
monitors the station while the client runs and saves its exit status
in `station.log`. Ten more full-ring attempts and a complete ten-case
comparison passed with the same station binary.
