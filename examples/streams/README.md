# TCP from two Cathedral applications

The [stream client](../../integrations/cathedral/streams/) reads and
writes bytes through an authenticated channel. The provider owns the
device and decides which Linux peer each application can reach. Neither
application has a device handle. This is an isolated cleartext test with
synthetic addresses, fixed TCP initial sequences and no upstream link.

To serve Linux clients through the same IPC calls, see the
[incoming worker example](incoming/). It handles three half-closes
while a delayed worker fills its receive window and cancels.

For a connected UDP socket with whole messages and deferred receives,
see the [datagram example](datagrams/). One application resolves two
addresses while another has an unread, empty datagram. The
[SNTP worker](sntp/) checks a clock reply and refuses a leap alarm
while the resolver keeps its own channel. The [Chat application](chat/)
edits a refused draft and rejects malformed datagrams on two private
channels. Run [Chat alongside an HTTP reader](workers/) to cancel a
waiting UDP task partway through a download and verify both grants close.

For an isolated Ethernet link between two VMs, try [paired Chat](guests/)
or [HTTP with a slow reader](guests/http.md). Each guest runs its own
device owner and one independent application.

For a real application protocol, the [MQTT 5 guest](mqtt/) completes
crossed QoS 2 exchanges while another subscription fills a receive
window and times out. The [optional local lookup](mqtt/discovery.md)
checks the broker address with Avahi before granting either stream.

## Follow a connection

1. The [launcher](../cathedral/service/tasks.omg) runs one ELF as three
   separate tasks. The supervisor gives the provider one end of a pair
   of IPC channels. It keeps its own launch channel. The provider
   obtains an address and answers the supervisor's brokered DNS request
   for `omega.invalid`. Only after checking that answer does the supervisor
   transfer the remaining channel rights to the other reader.
2. The [provider](provider.omg) attaches a separate permit to each channel.
   Each gets one socket, one broker flow, a 1200-byte page budget and
   65536 bytes per second. The supervisor can queue four send bytes.
   The delayed reader can queue 16 in the default profile. Both expire within
   18 seconds or at the end of the address assignment. Each pass checks
   the clock and address, accepts one input frame, visits each channel
   once and polls for one output frame.
3. The [delayed reader](consumer.omg) opens port 41900 to Linux port 18182,
   offers `holdmore` in the default profile. Only `hold` is admitted.
   It reads 224 zero bytes. Linux offers 8192 zero bytes.
   The reader sleeps five seconds. The remaining 4096 bytes of receive
   space fill and the socket advertises a zero window.
4. The supervisor waits one second and opens port 41901 to Linux port
   18183. It writes `one\ntwo\n` in two four-byte prefixes, reading
   each echo in two-byte chunks before proceeding. The first sequence
   starts at `0xfffffff8` and wraps. Linux closes after eight bytes.
   The client checks EOF, requests its own FIN, waits for `Closed`,
   closes the flow and verifies that CHECK on its old tag is denied.
5. On port 41902 the supervisor sends a stale write of `late` on the old
   tag. It must be dropped. The new connection echoes `sky\nsea\n`.
   After TCP closes, the supervisor deliberately repeats a command
   number. The provider revokes that channel while the other reader
   still has 4096 unread bytes. That reader wakes and cancels its own
   flow. Cancellation discards local state without sending a TCP reset.

The [entry point](main.omg) checks the task exits. The provider checks
two TCP closes, one cancellation, a high water mark of one socket per
owner, exact bytes read and written, one dropped page, one rejected
command, no active sockets and release of broker grants. The clock
runs at 100 Hz in this guest. The tasks have a 4000-tick budget and
the host limits each QEMU run to 110 seconds. Scheduling can change
packet numbers and repetitions. The test requires the two successful
exchanges of the default profile to fit completely between zero-window
reports.

## Bound total application bytes

The default provider sets [byte limits](../../integrations/cathedral/streams/#limit-application-bytes)
on each authenticated channel before the first OPEN. The delayed reader
can send four bytes and read 224. Its initial offer fits its queue. The
short write comes from the lifetime limit. After 224 bytes it checks both
denial flags and submits another write and a deferred read. Both must
return `Denied` and the read must leave its destination untouched.
TCP still receives bytes. The provider checks the full 4096-byte ring
and confirms that zero more bytes are exposed to the reader.

The supervisor has 16 bytes in each direction across both connections.
It checks the write denial flag after the second echo, attempts to
write `more` and requires a refusal before completing the FIN exchange.
The provider checks the exact totals `4 224 16 16` in the serial log.
Only the live run can verify the rejected operations. The TCP trace
shows the accepted prefixes and the peer's repeated zero-window checks.

The idle and tail profiles keep their earlier four-byte send queues
and omit cumulative caps. Their delayed reader offers `hold` directly.

## Reconnect after a timeout

Select `IDLE=1` to try an independent failure while the first reader's
window stays closed. The trusted provider opts into
[keepalive](../../integrations/cathedral/streams/#monitor-an-idle-stream)
on both TCP grants. This short test policy uses a two-second idle period
and three probes separated by one second. A final one-second interval
leaves time for the third reply. Scheduling can delay probes.

- The reader on 41900 holds its full buffer for ten seconds. It keeps
  answering Linux window checks without sending its own idle probes.
- After the handshake on 41901 the supervisor issues a deferred read
  without sending any payload. The [private TAP](../sharing/tap.mk)
  drops only bare Linux ACKs from 18183 to 41901. The guest sends three
  empty probes using sequence 4294967288. Exactly three Linux replies
  must hit that rule. These dropped packets are counted at Linux output
  and never reach the TAP capture.
- Only a zero-byte `TimedOut` result permits a retry. The supervisor
  closes the old broker flow, verifies the retired tag, and uses its
  remaining attempt on 41902. It rejects a stale write, exchanges
  `sky\nsea\n` and completes both FINs. The provider still checks all
  cleanup counters, now expecting one transport failure and one clean
  close. No application data went to the silent connection.

Run the two commands below with `IDLE=1` appended. The profile also
needs `unshare` with PID namespaces to retire waiting Linux children
and `iptables` or `ip6tables` inside the network namespace. Set
`IP6TABLES=ip6tables-nft` if needed. See `streams/drops.log` for counters.
The replay checks the packet sequence. Only live checks can establish
why packets disappeared, the result delivered to the client, and the
final state of the grants. Linux increases the delay between persist
checks. The replay requires a repeated zero window during the second
application's activity and no reopening. It does not require another
persist check after the last FIN. The live provider verifies the reader
still has 4096 buffered bytes after the second connection closes.

## Recover a lost write

Append `TAIL=1` to the [isolated TAP commands](#run-on-an-isolated-tap).
Use the same namespace and firewall prerequisites as the idle profile.
Run the two profiles separately. The provider requests
[tail probes](../../integrations/cathedral/streams/#probe-the-last-unacknowledged-write)
on the supervisor's TCP grant before it opens a socket. Both connections
negotiate SACK. The delayed reader keeps its own grant without probes.

The first write on 41901 delivers `one\n` and supplies a round-trip
sample. Linux drops the next four bytes, `two\n`, at INPUT after the TAP
capture. The [rules](../sharing/tap.mk) match only four-byte PSH+ACK
segments from the guest's first echo port to 18183. The first matching
packet passes, the next drops, and later copies pass within this bounded
exchange. The supervisor writes once at the application layer.

A probe repeats the four bytes from sequence 4294967293 across the
sequence wrap. The echo must arrive exactly once before a clean close.
The next connection on 41902 exchanges `sky\nsea\n` without loss.
The live provider checks the handle and generation at transmission,
one probe, no ordinary retries, two enabled sockets and no extra quota
charge. Both sockets must close with the reader still full. The replay
checks the repeated payload and timing. Packet traces alone cannot
identify which TCP timer fired.

## Replay without a device

```bash
make inspect
make -f examples/streams/peer.mk replay
cat build/streams-{4,6}.tsv.account build/streams-{idle,tail}-{4,6}.tsv.account
```

The [checks](peer.mk) use the inspector to verify DNS, TCP addresses,
ports, checksums, payloads, sequence numbers, both FIN exchanges and
the delayed reader's window. The TSV counts overlapping Linux payload
by byte position, including repeats. Packet evidence cannot establish
which pages the applications accepted. The live check also requires
guest account and termination markers and compares every TCP row with
TShark using raw sequence, acknowledgement and window values.

## Run on an isolated TAP

Use the [guest toolchain, inspector and kernel](../cathedral/README.md#build-the-kernel)
and the [private Linux namespace setup](../sharing/tap.md).
Use dnsmasq with DHCP and router advertisement support, TShark, socat
and GNU `dd` and `head`. Set `SOCAT` for a nonstandard path.
The default profile starts the two socat services without nginx or loss rules.
The [runner](../sharing/tap.mk) requires an empty child network
namespace and checks the TAP routes.

```bash
make -C "$NETWORK" -f examples/cathedral/Makefile tap GUEST=streams IP_VERSION=4
make -C "$NETWORK" -f examples/cathedral/Makefile tap GUEST=streams IP_VERSION=6
```

Look in `build/network-guest/` under each printed work directory for
`build.txt`, `streams.log`, `streams.pcap`, `streams/segments.tsv`
and `streams/tshark.tsv`. IPv4 uses guest `10.0.2.15` and peer
`10.0.2.2`. IPv6 uses guest `2001:db8:1::15` and peer `2001:db8:1::2`.

## Recorded boots

[Network b475329](https://github.com/CathedralOS/Network/commit/b475329e417f1ea445edd62893fbbc354f6008c2)
used Cathedral `cca8bf49a568db15db102940f8e359f5017e2a3a` and Omega
`e1b53fc4de40737f5fd1a0b9bbd7af8f96fcf3e2` for the kernel, tools,
guest and inspector. Each boot passed 70 native and Psi comparisons
before packaging. Linux 6.18.64 ran QEMU 10.0.13 with TCG, dnsmasq
2.91, socat 1.8.0.3, coreutils 9.7 and TShark 4.4.19.

| Capture | ELF bytes | Delayed bytes unique / repeated | First and last zero window | First echo SYN to final ACK | Second echo SYN to final ACK |
| --- | ---: | ---: | ---: | ---: | ---: |
| [IPv4](ipv4.pcap) | 372080 | 4320 / 344 | 39–79 | 42–57 | 60–75 |
| [IPv6](ipv6.pcap) | 372080 | 4320 / 536 | 42–79 | 43–62 | 63–77 |

In the IPv6 capture, Linux repeats its first FIN at packet 57 before the
guest acknowledges packet 56. Both have sequence 2822896939 and ACK 1.
Replay counts this separately and still requires exactly eight bytes
per echo in each direction. These measurements are specific to the
recorded boots.

## Recorded byte limits

The [IPv4](limited-4.pcap.gz) and [IPv6](limited-6.pcap.gz)
captures used Cathedral `7298e36820cf19183926083de30a79b0edeaab95` and
Omega `e1b53fc4de40737f5fd1a0b9bbd7af8f96fcf3e2`. The source references
in the two build logs are Network `ec648b14` and `89468608` respectively.
The Omega sources are identical across these revisions. Each guest ELF
was 437,616 bytes. Both builds passed 114 native and Psi comparisons.

| Family | Unique bytes to delayed socket | Verified repeat bytes | First and last zero-window packets | Delivered to reader |
| --- | ---: | ---: | --- | ---: |
| IPv4 | 4320 | 344 | 39 and 74 | 224 |
| IPv6 | 4320 | 0 | 40 and 75 | 224 |

Both serial logs confirmed the remaining 4096 bytes were buffered
and denied, the two application totals, the stale page refusal and
zero active sockets after cancellation. The earlier records above
use the original send queues without these cumulative limits.

## Recorded idle boots

[Network f745d74](https://github.com/CathedralOS/Network/commit/f745d74305aad72a4468f07ef266968c989d0e51)
built both 417136-byte guest executables with the same Cathedral and
Omega pins above. Each build passed 97 native and Psi comparisons.
Both bundles booted with the isolated PID namespace and replay checks.
The captures below use Linux 6.18.64, QEMU 10.0.13 with TCG, socat 1.8.0.3 and
TShark 4.4.19.

| Capture | Zero-window reports span | Probe frames | Dropped packets / IP bytes | Reconnect SYN to last ACK |
| --- | ---: | --- | ---: | ---: |
| [IPv4](idle-4.pcap) | 39–49 | 45, 46, 47 | 3 / 120 | 50–65 |
| [IPv6](idle-6.pcap) | 39–52 | 47, 48, 50 | 3 / 180 | 53–67 |

Each reader's peer delivered 4320 unique payload bytes. Linux repeated
536 payload bytes over IPv4 and none over IPv6. The Linux and guest accounts
are local evidence from these boots. An interrupted network outside
the lab can have many other causes.

## Recorded tail probes

[Network db0fbf0](https://github.com/CathedralOS/Network/commit/db0fbf0e369f2e33e7de86528974e60a928bf849)
used Cathedral `cca8bf49` and Omega `e1b53fc` for both 429424-byte
guest executables. Each build passed 105 native and Psi comparisons.
The [guest toolchain guide](../cathedral/README.md#build-the-kernel)
explains the compiler pins. The inspector used Omega `b74e435`.
The peer and emulator versions match the idle runs above.

| Capture | First and last zero window | Original → probe | Linux INPUT drops / IP bytes | TAP delay | Reconnect SYN to last ACK |
| --- | ---: | --- | ---: | ---: | ---: |
| [IPv4](tail-4.pcap) | 37–78 | 49 → 52 | 1 / 44 | 209.610 ms | 59–74 |
| [IPv6](tail-6.pcap) | 42–83 | 54 → 57 | 1 / 64 | 217.768 ms | 64–79 |

Both boots verified the serial marker
`Network tail probe delivered once without ordinary retries`. The
reader received 4320 unique bytes. Linux repeated zero bytes over
IPv4 and 344 bytes over IPv6 on that separate stream. TShark matched
every TCP row. TAP intervals include QEMU scheduling on a shared host.
The [endpoint tests](../../stack/endpoints/tcp_window/tail_tests.omg)
use a supplied monotonic clock for exact timer assertions.
