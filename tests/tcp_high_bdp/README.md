# High-BDP Userspace TCP Live Linux Kernel Interop & Benchmark

Runs Network's formally verified, caller-sized High-BDP userspace TCP endpoint
([`stack/endpoints/tcp_window/scalable.omg`](../../stack/endpoints/tcp_window/scalable.omg))
directly against the live Linux kernel TCP stack over an isolated `veth` pair
via `AF_PACKET` `SOCK_RAW` (no `/dev/net/tun` required).

## What It Verifies

1. **16 MiB Upload (`CUBIC`, 1 MiB ring, `wscale=5`):** full congestion window
   ramp to 1,048,576 B against Linux's 5.3 MiB scaled receive window, RFC 3168
   ECN (`SYN+ECE+CWR`, `ECT(0)`), SACK-Permitted, clean 4-way FIN teardown, and
   exact byte-for-byte payload verification.
2. **16 MiB Upload (`BBR` pacing, 1 MiB ring, `wscale=5`):** delivery-rate
   pacing against the live Linux sink with zero retransmissions.
3. **16 MiB Upload (`NewReno`, 256 KiB caller-sized ring, `wscale=3`):** verifies
   runtime caller-sized ring parameterization under the 6 MiB stack ceiling.
4. **16 MiB Download (`CUBIC`, 1 MiB ring, `wscale=5`):** Linux kernel streams
   16 MiB into Omega's 1 MiB RX ring with scaled advertised window > 65,535 B,
   zero double delivery, and exact byte-for-byte verification.
5. **Live RFC 6675 SACK Upload Loss Recovery (2 MiB, 3 dropped in-flight
   segments):** verifies surgical 3-for-3 SACK fast retransmission (`tx_retx=3`,
   zero spurious retransmits, zero RTO stalls) and independently validates the
   captured PCAP with TShark (`ip.checksum.status == 1`, `tcp.checksum.status == 1`,
   `tcp.options.wscale.shift == 5`, `ip.dsfield.ecn == 2`, `tcp.window_size > 65535`,
   and real Linux `tcp.options.sack_le` blocks).
6. **Live RFC 2018/6675 SACK Download Loss Recovery (2 MiB, 3 dropped Linux
   segments):** verifies Omega's coalesced SACK block emission (`tcp.options.sack_le`
   and `tcp.options.sack_re`) and scaled receive window (> 65,535 B) via TShark.

## Route

- [`build.omg`](build.omg): builds `tcp_high_bdp` with explicit `PacketLink`
  `AF_PACKET` bindings and `{system}` time/argument/console services.
- [`link.omg`](link.omg): minimal Linux `AF_PACKET` `SOCK_RAW` boundary trait.
- [`main.omg`](main.omg): pure-Omega Ethernet + ARP + IPv4 + `ScalableEndpoint`
  station with 16-segment `poll_batch` emission and deterministic drop injection.
- [`peer.py`](peer.py): isolated Linux kernel TCP sink/sender and `SIOCETHTOOL`
  offload disable helper.
- [`Makefile`](Makefile): runs all 6 live scenarios under `ulimit -s 6144` and
  runs TShark differential assertions.

## Run

```bash
make -f tests/tcp_high_bdp/Makefile check
```
