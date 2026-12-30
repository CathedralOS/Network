# Keep one TCP stream while the next hop changes

[The station](handover.omg) opens one IPv6 socket, sends four bytes at
a time and compares every byte returned by Linux. The next hop changes
while the socket remains open. Linux drops the first data packet on the
secondary interface. The retry crosses the 32-bit TCP sequence boundary.

| Profile | Sent by the application | TCP payload on TAP | Linux echo | Result |
| --- | --- | --- | --- | --- |
| [tcp](routers-tcp.pcap) | 12 bytes | 16 bytes | 12 bytes | Primary restored. Both peers close |
| [lost](routers-lost.pcap) | 12 bytes | 12 bytes | 8 bytes | Both routers withdrawn. Operation fails with `Unreachable` |

Each column counts a different event. A successful write admits bytes to
the service queue. One retry adds four bytes to each outgoing capture.
In `lost`, four admitted bytes never reach TAP. Linux echoes each
delivered byte exactly once.

For loss without Router Advertisements withdrawing a route, see
[the silent router test](silent.md).

## Replay without a device

From the Network root, run

```bash
make inspect
make -f tests/tcp_linux/routers.mk replay
build/inspect/inspect tests/tcp_linux/routers-tcp.pcap --follow 18 --hex
build/inspect/inspect tests/tcp_linux/routers-lost.pcap --follow 18 --sequence
```

[The offline checks](handover.mk) require one connection, one identical
repeat at sequence 4294967293, fresh neighbor confirmations, correct MACs
on every segment and exact payloads in both directions. The inspector
reports four repeated bytes from the station and zero from Linux. The
reference packet IDs above apply to the checked-in captures. The live
test discovers the SYN in each new trace.

## Run against Linux

Follow the [router lab setup](routers.md#run-with-linux-peers). Also
install GNU `/bin/dd` and ip6tables with the length and statistic
matches. Run only the isolated recipe from the Network root.

```bash
make inspect
IP6TABLES=ip6tables-nft make -f tests/tcp_linux/routers.mk handover
```

The default command is `ip6tables`. The [harness](routers.mk) creates a
fresh user and network namespace for each case and refuses unexpected
links or main routes. The input rule is confined to that namespace,
interface `router3` and the test tuple. The rule selects the first of
every hundred matching 64-byte IPv6 packets. Each case requires exactly
one match. TAP capture precedes the Linux input drop. TShark independently
checks checksums, sequence numbers, payloads and the retransmission.
Each case prints a directory under `build/routers/` with station logs,
packet capture, rule counters, inspector output and TShark comparisons.

Both Linux interfaces share one kernel. The echo address
`2001:db8:2::2` is on that kernel's loopback. The harness changes the
return route explicitly. Linux accepts one TCP connection on port 18181
and echoes up to 12 bytes via socat and dd. This covers announced route
withdrawal and restoration. It does not model a silent router outage,
an IP address change or forwarding through two physical routers.

## Follow the socket

1. [Acquire both routers](main.omg) within 12 seconds. Use the same
   pinned address and MAC policy as [the UDP exercise](routers.md).
   Grant one socket with a four-byte send budget and a 45-second total
   deadline. Connect from `2001:db8:1::1` port 48181.
2. Send `one\n` through the primary. Wait for acknowledgment and the
   exact echo before changing the return route and withdrawing the
   primary. [The driver](../../stack/sockets/driver.omg) must resolve
   the secondary without changing the handle generation.
3. Send `two\n` and retry it once through the secondary. The sequence
   starts at 4294967293. The Linux acknowledgment wraps to 1. Wait for
   all four returned bytes before the next change.
4. In `tcp`, restore the primary, resolve it again and send `end\n`
   starting at sequence 1. Wait for the peer's EOF, shut down and check
   the final ACK. In `lost`, withdraw the secondary, queue `end\n`
   and poll. The driver releases all four pending bytes, emits no frame
   and rejects a late write.
5. Verify the account's byte totals, one peak socket, zero active
   sockets, and exactly one close or one failure. Revoke the grant and
   withdraw the address. Only the live run checks this internal state.

## Reference run

Captured from [Network 898dcb6](https://github.com/CathedralOS/Network/commit/898dcb67d1a25666f487c4749a0487b345782039)
with Omega `b74e4359739bf9552b03f121240c735c51a1c224` and Cathedral
`cca8bf49a568db15db102940f8e359f5017e2a3a`. The [UDP lab versions](routers.md#reference-run)
also apply here. GNU dd 9.7 and ip6tables 1.8.11 with the nf_tables backend
were used. Both captures had zero reported drops.

| Profile | Frames | Observation |
| --- | --- | --- |
| Both | 17–22 | Primary confirmed. SYN, SYN-ACK and the first four bytes in each direction |
| Both | 27–29 | Primary advertises zero lifetime. Secondary confirmed |
| Both | 30–32 | Two identical outgoing segments through the secondary, one echo with ACK 1 |
| tcp | 37–41 | Primary advertises 2000 seconds. New confirmation and the final exchange |
| tcp | 42–45 | Linux FIN, client ACK and FIN, Linux ACK. The station returns 0 |
| lost | 37 | Secondary advertises zero lifetime. No subsequent TCP frame. The station returns 60 |

The replay check rejected 28 altered copies of these traces, each
missing one handshake, data, closure, withdrawal, restoration or
neighbor confirmation packet.
