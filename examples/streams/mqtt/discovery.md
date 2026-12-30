# Confirm a local broker address before opening either stream

The [MQTT provider](provider.omg) can require a second check after
the guest's normal DNS bootstrap. It sends one multicast DNS question
to the private TAP. Avahi responds on the guest's unicast address.
Only the previously authorized address can unlock the two existing
MQTT grants.

**Run only on the isolated lab link.** The name, question ID, source
port and endpoints are static for replay. A machine on the link could
read the name, inject an answer or suppress it. Neither this check nor
the cleartext MQTT session authenticates the broker. The application
has no access to the NIC or to multicast. A lookup must never confer
permission to contact a new address.

## Path through the provider

1. DHCP or SLAAC installs the guest address. The normal bootstrap
   checks `omega.invalid` with dnsmasq. Both workers are device-free.
   The provider has no active application sockets at discovery time.
2. [Discovery](discovery.omg) sends the [one-shot question](../../cathedral/service/local_peer.omg)
   for `fixture.local` on interface scope 1. It uses guest MAC
   `52:54:00:12:34:56`, UDP port 41950, ID 0x4701, class IN, and
   TTL or hop limit 255. Neither a listener nor group membership is
   required for a legacy unicast answer.
3. The provider polls for at most 512 turns and two seconds. The usual
   interface lease, neighbor handling and idle parking remain active.
   The return datagram must be unfragmented and untagged. Verify the
   IP pair, MAC pair, ports, checksums and hop limit before inspecting
   the answer. Avahi also sends multicast probes and announcements
   from 5353 to 5353. These cannot satisfy the request.
4. Only a unicast response from MAC `52:55:0a:00:02:02` and the
   pinned address on UDP port 5353 with a matching identifier can
   end the lookup. The [address client](../../../clients/dns/mdns.omg)
   checks the echoed question, authoritative direct answer and short
   TTL. The grant deadline is the earliest of that TTL, the interface
   deadline and the normal 18-second socket limit.
5. On the approved boot both sockets complete the normal [QoS 2
   exercise](README.md). When the address differs, the provider
   releases the interface and exits normally without granting either
   connection. Each application observes an unsuccessful open.
   The supervisor returns 37. A transport or timeout failure also
   blocks both connections and fails the provider.

| Family | Query | Guest | Multicast destination | Server and approved answer | Rejected answer |
| --- | --- | --- | --- | --- | --- |
| IPv4 | A | 10.0.2.15 | 224.0.0.251, 01:00:5e:00:00:fb | 10.0.2.2 | 10.0.2.9 |
| IPv6 | AAAA | 2001:db8:1::15 | ff02::fb, 33:33:00:00:00:fb | 2001:db8:1::2 | 2001:db8:1::9 |

## Reproduce

Follow the [MQTT prerequisites](README.md#run-locally). Use Debian
x86-64 with glibc, coreutils, ldd and a trusted avahi-daemon binary.
Set `AVAHI` to its path if absent from PATH. For unpacked libraries
set `AVAHI_LIB` to their absolute directory. The tested Debian trixie
packages are avahi-daemon and libavahi-core7 0.8-16, and libdaemon0
0.14-7.1+b3.

The [peer setup](avahi.mk) runs only after checking the fresh network
namespace, TAP and connected routes. It copies the daemon, loader and
libraries to an empty private root and runs it under chroot as the
unprivileged user mapped to namespace root. Only the TAP is enabled.
The daemon has one static fixture, no host service directory, no
D-Bus, no wide-area lookup and no public route. Every boot uses a
separate network namespace. No host daemon is required or modified.

```bash
make -f examples/cathedral/Makefile tap GUEST=streams MQTT=1 MDNS=1 IP_VERSION=4
make -f examples/cathedral/Makefile tap GUEST=streams MQTT=1 MDNS=1 IP_VERSION=6
```

Read `streams.log`, `streams.pcap`, `streams/avahi.log` and
`streams/broker.log` under the printed `build/network-guest` directory.
The second boot uses the same image and stores its evidence under
`alternate/`. The [checks](local.mk) compare TShark and inspector,
then distinguish two completed application sessions from a refusal
with no TCP packets or broker session.

## Replay

```bash
make inspect
make -f examples/streams/mqtt/peer.mk replay-mdns
build/inspect/inspect build/guest-mdns-approved-6.pcap \
  --tsv dns.id,dns.qtype,dns.answer.ttl,udp.payload --where 'udp.port=41950'
```

Offline replay verifies the question and response, the address
decision implied by the payload and all guest TCP traffic. The guest
logs establish how tasks actually handled the answer.

## Recorded runs

Both fresh builds used Network `8ab0b9a9a2fb684380962ee9147b339b7e0bd758`,
Cathedral `cca8bf49` and Omega `e1b53fc`. Each passed 124 native and
Psi comparisons and booted twice. The table gives packet numbers.

| Capture | Question | Unicast answer | First TCP SYN | Active TCP SYN | Guest exit |
| --- | ---: | ---: | ---: | ---: | ---: |
| [IPv4 approved](approved-4.pcap.gz) | 16 | 17 | 20 | 51 | 0 |
| [IPv4 alternate](alternate-4.pcap.gz) | 16 | 17 | None | None | 37 |
| [IPv6 approved](approved-6.pcap.gz) | 13 | 14 | 17 | 54 | 0 |
| [IPv6 alternate](alternate-6.pcap.gz) | 13 | 14 | None | None | 37 |

The approved connections reached zero receive credit at packets 45
and 48 respectively before the active session connected. In each
alternate run the observer received no reply, both applications failed
to open a stream and the provider reported no grant.
