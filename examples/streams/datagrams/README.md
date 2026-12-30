# Connected UDP for two guest applications

The supervisor resolves A and AAAA for `catalog.invalid` through
dnsmasq. The other worker shares the provider and deliberately leaves a
datagram unread. Both applications are device-free. A separate
[Linux peer](peer/main.omg) sends empty, oversized, wrong-source and
late datagrams through ordinary kernel sockets on the private TAP.
There is no upstream DNS server, public route or bridge.

## Who chooses the peer

The [provider](../datagram_provider.omg) gives each authenticated
channel one [connected UDP permit](../../../integrations/cathedral/streams/#connected-udp).
Only it chooses addresses, ports, socket credit and expiry. One
channel cannot request the other's tuple. A datagram is delivered
only if it passes the stack's scope, route, link, address, port and
checksum checks. Source filtering is not cryptographic authentication.

| Worker | Local port | Linux port | Send limit | OPEN limit |
| --- | --- | --- | ---: | ---: |
| Delayed reader | 41920, then 41921 | 18186 | 1188 bytes | 2 |
| Resolver | 41922 | 53 | 33 bytes | 1 |

Each worker holds at most one socket. Its single transmit slot and
single receive slot count datagrams, including empty ones. Each permit
allows 65536 bytes per second and expires at the earlier of 24 seconds
or the address deadline. This guest uses fixed DNS transaction IDs and
source ports for replay. Do not reuse these choices for open networks.

## Follow an application request

1. The [launcher](../../cathedral/service/tasks.omg) verifies the initial
   brokered DNS answer for `omega.invalid` before handing a second
   channel to the delayed reader. This is separate from the application
   resolver below.
2. The [delayed reader](../datagram_client.omg) rejects an outbound
   1189-byte payload without spending an IPC command number. It sends
   one empty datagram and sleeps for seven seconds. The peer first
   tries port 18187 at the approved address and then port 18186 at
   another IP. Neither may fill the empty receive queue. The authorized
   empty reply fills the slot. A subsequent `extra` is dropped.
3. Once this overflow is recorded the second channel gets its turn.
   The supervisor sends two questions through the
   [datagram client](../../../integrations/cathedral/streams/datagram.omg)
   and validates the responses with [DNS wire parsing](../../../protocols/dns/wire.omg).
   Each answer must have the correct question, identifier, type, TTL
   of 60 seconds and exactly one direct address. The expected records
   are `192.0.2.93` and `2001:db8::93`. Neither answer grants
   permission for further contact. The provider confirms the other
   socket still has a readable zero-byte datagram when DNS completes.
4. On wake the worker accepts the empty datagram into a zero-byte
   buffer. An immediate second receive returns `WouldBlock`. The next
   request returns `payload`. A three-byte buffer stays unchanged and
   the reply reports `TooSmall` with length seven. The worker retries
   the receive with enough space and checks all seven bytes.
5. The peer sends 1189 bytes on request. This exceeds the IPC payload
   limit even with a full buffer. The provider drops the datagram,
   charges one more drop and reports `TooLarge`. A full 1188-byte
   request and response then succeed without fragmentation at the
   fixture MTU. The client checks every byte.
6. CLOSE releases the original socket. The next OPEN receives port
   41921 under a fresh generation. Linux sends `late` to the old port
   and `fresh` to the new one. Only `fresh` can reach the worker.
   All three socket attempts end in CLOSE. Both channel grants per
   application and all socket slots must be free at return.

The provider accounts for 1202 bytes sent and 1200 received by the
delayed worker, plus two drops. The resolver sends 66 and receives 110
bytes. The wrong-source and late datagrams have no matching owner.
These counters exclude bootstrap and packet headers. Only complete
UDP payloads delivered to the caller contribute to the read count.

## Replay the packet evidence

Use the Network compiler and run from the repository root.

```bash
make inspect
make -f examples/streams/datagrams/peer.mk replay
build/inspect/inspect examples/streams/datagrams/ipv4.pcap \
  --tsv udp.src_port,udp.dst_port,udp.length,udp.checksum_status \
  --where 'udp.port=41920 || udp.port=41921'
build/inspect/inspect examples/streams/datagrams/ipv6.pcap \
  --tsv dns.id,dns.qtype,dns.answer.a,dns.answer.aaaa.high,dns.answer.aaaa.low \
  --where 'udp.port=41922 && dns.qname=catalog.invalid'
```

The [checker](peer.mk) requires the exact UDP peer tuples, message
order, lengths, checksums and fixture payloads, including the two
untrusted sources and one late arrival. It checks DNS answers
independently. UDP length eight means an empty payload. The packet
trace can show when Linux sent the data. Only guest counters, checks
and exit status establish which application consumed it.

## Boot against Linux

Use the [guest build](../../cathedral/README.md#build-the-kernel)
and [isolated TAP prerequisites](../../sharing/tap.md). Use a regular
user with user namespaces, a private network namespace, QEMU, dnsmasq
and TShark. The test adds a second Linux address on the same TAP with
no route of its own. IPv4 uses guest `10.0.2.15`, peer `10.0.2.2` and
unapproved `10.0.2.9`. IPv6 uses guest `2001:db8:1::15`, peer
`2001:db8:1::2` and unapproved `2001:db8:1::9`. The Linux program
accepts only the expected synthetic tuples and sends only after
matching a request.

Run the first command with the repository compiler. Switch to the
guest compiler and matching library for both TAP commands. Each TAP
invocation also builds the [Linux peer](peer/build.omg).

```bash
make -f examples/cathedral/Makefile check GUEST=streams DATAGRAM=1 IP_VERSION=6
make -f examples/cathedral/Makefile tap GUEST=streams DATAGRAM=1 IP_VERSION=4
make -f examples/cathedral/Makefile tap GUEST=streams DATAGRAM=1 IP_VERSION=6
```

Under `build/network-guest/` in each printed directory, inspect
`streams.log`, `streams-dns.log`, `streams/peer.log` and
`streams.pcap`. The checker compares every non-DHCP UDP row and
payload against TShark in `streams/messages.tsv` and
`streams/tshark.tsv`. Both the test and the live network operation
have explicit deadlines. Packet loss in this profile fails the lab.

## Recorded runs

These captures use the unmodified 404848-byte guest ELF from Network
`66b8db1a737960f1d1bc7147cc0be8dfffc3c63a`. The two clean builds with
Cathedral `cca8bf49a568db15db102940f8e359f5017e2a3a` and Omega
`e1b53fc4de40737f5fd1a0b9bbd7af8f96fcf3e2` passed 87 native and
Psi comparisons each. The Linux peer, TAP configuration and checker
at Network `12e13fd14c2db1068c777234f23c47da3a2c5cb0` add the
wrong-address attempt. Only those three host files changed. The
kernel and bundle were compared byte for byte against the clean
builds before booting with QEMU 10.0.13. Both guests returned zero
and the Linux 6.18.64 checks matched TShark 4.4.19.

| Datagrams | [IPv4 packets](ipv4.pcap) | [IPv6 packets](ipv6.pcap) |
| --- | --- | --- |
| Empty request, wrong port, wrong IP | 16, 17, 18 | 18, 19, 20 |
| Empty reply, overflow | 19, 20 | 21, 22 |
| A and AAAA replies | 22, 24 | 24, 26 |
| Oversized then maximum reply | 30, 32 | 33, 35 |
| Late then fresh reply | 36, 37 | 39, 40 |

These numbers identify the committed captures. The checker derives
the rows from each new run so neighbor traffic may change them.
