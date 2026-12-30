# Chat between two Cathedral guests

For TCP, try the [paired HTTP server and slow reader](http.md) on the
same private link.

Use this example to see the entire path from a draft in one VM to
history in another. Each VM runs the same program bundle and has its
own kernel, VirtIO-net driver, network provider and [Chat
worker](../chat/process/direct.omg). A private QEMU stream carries
Ethernet frames directly between the guests. The host runs no Chat
relay or IP service.

## Start with the wire

Run from the Network root with the [normal toolchain](../../../README.md).

```sh
make inspect
make -f examples/streams/guests/peer.mk replay
build/inspect/inspect examples/streams/guests/allowed-6-alice.pcap \
  --tsv eth.src,eth.dst,icmp.type,udp.src_port,udp.dst_port,udp.payload
```

The [replay checks](capture.mk) use offsets from the inspector to compare
all Ethernet bytes seen at both ends. Independent capture clocks can
differ, so replay compares the collection of frames and checks the
order of the two application messages separately on each side. Look
for `68656c6c6f` from Alice and `6f6b` from Bob. Both payloads and
their checksums must match. Omitting a frame from one side fails
replay.

## Follow one message

1. The [supervisor](main.omg) starts a [provider](provider.omg) on a
   private control channel. Only the provider holds a network device.
   The provider looks up the local MAC in a fixed two-station
   [configuration](../../cathedral/service/direct.omg). A different
   station gets no route, no grant and no Chat launch.
2. After approval the supervisor starts one independently packaged
   worker with a clock and two channel handles. A local argument
   selects the scripted draft and expected history. The worker has
   no NIC or launch loans.
3. Each provider installs one exact host route and a single UDP
   permit for 24 seconds. The [receive-first option](../../../integrations/cathedral/streams/#connected-udp)
   lets Bob resolve Alice at OPEN, before he has any message to send.
   Both peers require a solicited ARP or NDP reply and the approved
   MAC. Bob waits for this confirmation before responding to Alice's
   neighbor request, so her first datagram can arrive on a ready socket.
4. Alice types `hello!`. The provider refuses all six bytes. Her draft
   remains editable and her history stays empty. One backspace leaves
   `hello`, which fits. Bob reads it and receives the same refusal for
   `ok!` before sending `ok`. Each worker verifies two complete lines
   and checks which one it wrote.
5. Each provider checks one open, one close, both byte counts, no
   dropped datagrams and release of the account and grants. Both
   supervisors collect their children. There is no shared task ID
   or cross-kernel handle.

| Station | Ethernet | IPv4 | IPv6 | UDP port | Write and read limits |
| --- | --- | --- | --- | ---: | --- |
| Alice | `52:54:00:12:34:56` | `192.0.2.1` | `2001:db8:2::1` | 41930 | 5 and 2 bytes |
| Bob | `52:54:00:12:34:57` | `192.0.2.2` | `2001:db8:2::2` | 41931 | 2 and 5 bytes |

The fixture trusts the local host, QEMU and the two exact bundles.
The private channels authenticate local callers. The wire is cleartext.
MAC and IP checks cannot establish a remote identity. This is a fixed
point-to-point link with no address assignment service, upstream route,
user accounts or authenticated transport. UDP payloads are sent once.
A lost message or excessive boot skew can end the test at its deadline.

## Boot and compare

Use an ordinary Linux account with private user, network and PID
namespaces, QEMU with the `stream` backend, OVMF, `ip` and TShark.
Set `QEMU`, `OVMF` and `LLVM_BIN` to absolute paths as in the
[guest setup](../../cathedral/#build-the-kernel). Set `GUEST_OMEGA`
to the clean Omega checkout at
`e1b53fc4de40737f5fd1a0b9bbd7af8f96fcf3e2` with its release compiler.
The sibling Cathedral repository must contain
`6fc011b44ab36de69e11712d486684b43dc1a948`.
Run from a clean Network checkout.

```sh
make -f examples/cathedral/Makefile verify-pair
```

The [builder](../../cathedral/reader.mk) creates fresh shared clones
under `TMPDIR` or `/tmp`. Keep their sources available. It boots kernel
smoke once and packages one bundle for each family. Each VM receives
a private copy. The runner starts a new namespace with only a down
loopback interface and empty IP routes. Both network backends use the
same Unix socket under a private directory. Neither TAP nor a host
bridge is required.

The first pair must show both histories, exact counters, task cleanup
and `Returned(0)` twice. A second run uses unlisted MACs ending in
`58` and `59`. Each supervisor must skip the Chat worker and return
37. The refused profile accepts no application traffic or ARP.
Before the application starts, OVMF can send ICMPv6 type 131
membership reports and a link-local duplicate-address probe. Replay
allows at most two reports and one probe per station. It checks their
exact format, source, destination group, target and checksum. The two
captures must still agree.

Read `pair-4.log` and `pair-6.log` for work directories. Live checks
also compare frame lengths, UDP payloads and checksum status with
TShark. Only a live boot checks authority, refusal of the two larger
drafts and both final histories.

## Recorded boots

Network `2cd59228dd0d857c8844d9d7c28a29e9e7a2dbf5` passed 121
native/Psi comparisons per family and eight UEFI boots with the pins
above. The combined supervisor/provider ELF was 273,776 bytes.
The independent Chat worker was 40,304 bytes. Both allowed pairs
carried the greeting and response in frames 8 and 9.

| Pair | Alice's capture | Bob's capture | Complete Ethernet frames per side |
| --- | --- | --- | ---: |
| IPv4 approved | [Alice](allowed-4-alice.pcap) | [Bob](allowed-4-bob.pcap) | 9 |
| IPv4 refused | [Alice](refused-4-alice.pcap) | [Bob](refused-4-bob.pcap) | 0 |
| IPv6 approved | [Alice](allowed-6-alice.pcap) | [Bob](allowed-6-bob.pcap) | 9 |
| IPv6 refused | [Alice](refused-6-alice.pcap) | [Bob](refused-6-bob.pcap) | 2 |

The IPv4 refusal files contain just the PCAP header. The IPv6 refusal
files include one membership report and one link-local probe. Firmware
timing and neighbor retries can change these counts.

An additional IPv6 trial of Network
`9462e5e5054ec05487be2ef2923351208d5feb00` passed both outcomes
with the CI userland compiler and library
(`b74e4359739bf9552b03f121240c735c51a1c224`, local compiler SHA-256
`e01c3b0f432382834324e6ff65162a87cf4529173fee8c7fe35788a90df877d4`).
The UEFI kernel still used the [historical compiler](../../cathedral/#build-the-kernel).
The automated target uses that historical revision throughout.
