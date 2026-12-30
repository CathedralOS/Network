# Observe a clock over one UDP socket

[This worker](../sntp.omg) asks a private Linux chronyd for one
48-byte NTPv4 reply. The [SNTP client](../../../clients/ntp/) checks
the origin token, era window, synchronization flags, stratum, local
deadline and ordering of the server timestamps. The [provider](../datagram_provider.omg)
checks both socket accounts before releasing the device. A separate
[DNS worker](../datagram_client.omg) resolves both A and AAAA records
on its own connected socket, even when the clock reply fails.

**This is an unauthenticated diagnostic.** A stratum-8 local reference
can describe a completely wrong time. The guest reports the peer's
transmit timestamp and never adjusts a clock or accepts it as a
certificate time. The constant request token only correlates this
isolated fixture. Both its source port and bytes are public.

For a separate task supplying a fresh public correlation token over
a leased serial port, see the [optional token handoff](token/). The
ordinary guest below does not require COM2.

## Run the guest

Use the [Cathedral lab](../../cathedral/) and [isolated TAP](../../sharing/tap.md)
with TShark and the chrony daemon. The recorded runs used Debian
`chrony 4.6.1-3+deb13u2` for amd64. Use the package's `chronyd`
executable directly. No system daemon or system configuration is
needed. Set `CHRONYD` to its absolute path if outside PATH and
`CHRONY_LIB` to the library directory for a private extraction.
For the exact reference package, obtain
[`chrony_4.6.1-3+deb13u2_amd64.deb`](https://deb.debian.org/debian/pool/main/c/chrony/chrony_4.6.1-3+deb13u2_amd64.deb)
from Debian's signed package index and check the digest. On an
amd64 Debian host with its runtime dependencies installed, the
following extracts the daemon without starting a host service.

```bash
package=chrony_4.6.1-3+deb13u2_amd64.deb
digest=3b3fb6b13818c288ea0121038dc3220da869c6dc5d1e5c4d5f7b13647f3ff7e7
printf '%s  %s\n' "$digest" "$package" | sha256sum -c - || exit 1
peer=$(mktemp -d)
dpkg-deb -x "$package" "$peer"
export CHRONYD="$peer/usr/sbin/chronyd"
export CHRONY_LIB="$peer/usr/lib/x86_64-linux-gnu"
```

```bash
make -f examples/cathedral/Makefile check GUEST=streams SNTP=1 IP_VERSION=6
make -f examples/cathedral/Makefile tap GUEST=streams SNTP=1 IP_VERSION=4
make -f examples/cathedral/Makefile tap GUEST=streams SNTP=1 IP_VERSION=6
```

The [runner](chrony.mk) requires an empty user-owned network namespace,
a private TAP and no default route. It starts `chronyd -x` with
literal directives only, no upstream sources, no command sockets and
one allowed guest IP. It verifies clock control is disabled before
booting. QEMU has no other network. IPv4 uses `10.0.2.15` and
`10.0.2.2`, IPv6 uses `2001:db8:1::15` and `2001:db8:1::2`.

| Scope | Local port | Peer port | What crosses the link |
| --- | ---: | ---: | --- |
| Bootstrap | 41674 | 53 | One A or AAAA transaction for omega.invalid |
| Resolver | 41922 | 53 | A then AAAA for catalog.invalid with TTL 60 |
| Observation | 41923 | 123 | One fixed-header request and one complete reply |

Neither application receives an address or network device handle.
The provider gives each worker one connected socket and one datagram
slot per direction, 65536 bytes per second and up to 24 seconds
within its local address lifetime. The SNTP sender has 48 bytes of
credit. The request has a 2000 ms exclusive deadline and at most
65 receive calls. A reply must match the era window from 2024-01-01
through 2040-01-01 inclusive at seconds resolution. The PC clock
advances every 10 ms. A local round trip may measure zero.

## Compare both boots

The same bundle runs in two fresh namespaces. The first uses
`local stratum 8` to obtain a sample (status 0). The second omits
that reference. Chronyd replies with leap alarm 3 and stratum 0.
The guest refuses the sample (status 71), still completes both DNS
lookups and releases both sockets.

Inspect `build/network-guest/streams.log` and the same path under
`build/network-guest/alarm/`. The six decimal fields after
`Network SNTP sample` give leap indicator, stratum, reference ID,
local round trip in milliseconds, server processing milliseconds
and server transmit Unix milliseconds. The last two fields are zero
after refusal. The [checker](peer.mk) compares the complete UDP
payloads, ports, DNS answers and checksums with TShark. It compares
the inspector's exact timestamp words against the bytes and
recomputes the expected guest values with integer arithmetic.

## Replay

```bash
make inspect
make -f examples/streams/sntp/peer.mk replay
build/inspect/inspect examples/streams/sntp/alarm-6.pcap \
  --tsv ntp.leap,ntp.mode,ntp.stratum,ntp.origin,ntp.receive,ntp.transmit \
  --where 'udp.port=123'
```

A [capture](packet.awk) establishes what both peers sent, including
the timestamps in the alarm reply. Only the live guest outcome tells
you whether the worker accepted the observation.

## Recorded checks

Two clean builds of Network
`dbb5092bcf5b918db01999c5e4ed00324e6acdf1` used Cathedral
`cca8bf49a568db15db102940f8e359f5017e2a3a` and Omega
`e1b53fc4de40737f5fd1a0b9bbd7af8f96fcf3e2`. Each passed 101 staged
interpreter and native comparisons. Each ELF measured 413040 bytes.
The table reports guest measurements from these boots. Processing
includes any scheduling delay on the Linux peer. These times are
observations in a shared software emulator, without an accuracy claim.

| Capture | Request | Reply | Round trip ms | Published processing ms | Published transmit Unix ms |
| --- | ---: | ---: | ---: | ---: | ---: |
| [IPv4 local](observed-4.pcap) | 16 | 18 | 80 | 44 | 1798651949005 |
| [IPv4 alarm](alarm-4.pcap) | 18 | 19 | 120 | — | — |
| [IPv6 local](observed-6.pcap) | 16 | 17 | 80 | 5 | 1798652259657 |
| [IPv6 alarm](alarm-6.pcap) | 17 | 18 | 90 | — | — |
