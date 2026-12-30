# Two Cathedral Chat conversations on one device

[Cathedral Chat](https://github.com/CathedralOS/Cathedral/tree/6fc011b44ab36de69e11712d486684b43dc1a948/source/distribution/applications/chat/app)
edits drafts and stores history. The [Chat adapter](../../../integrations/cathedral/chat/)
submits each complete draft over a private [datagram grant](../../../integrations/cathedral/streams/).
This opt-in guest runs the real application model with scripted input.
The desktop and Store keep their existing authority.

[The supervisor](consumer.omg) runs Alice and launches a [separate
application ELF](process/main.omg) for Bob. Both check for a missing
device handle. [The provider](provider.omg) owns VirtIO-net, configures
the address and binds two channels to the approved Linux relay.
The [launch configuration](../../sharing/bundle.env) is unchanged.

| Session | Guest port | Relay port | Write and read limits |
| --- | ---: | ---: | --- |
| Alice | 41930 | 18190 | 5 and 2 bytes |
| Bob | 41931 | 18191 | 6 and 42 bytes |

Each grant opens once and expires within 24 seconds or at the address
deadline, whichever comes first. The provider gives each active channel
one turn per pass and checks exact totals and release of both grants.
Alice and Bob can start in either order.

- Alice tries `hello!`. The six-byte datagram exceeds her entire write
  limit. The draft stays editable and the peer receives nothing from
  this attempt. Backspace leaves `hello`, which fits.
- Bob sends `hi`. The [Linux relay](../datagrams/peer/chat.omg)
  responds with `X` and a newline in one datagram. Bob rejects the whole
  message and sends `?`. The next datagram holds 35 printable bytes.
  He rejects it too and sends `?` again. Both bad messages consume read
  credit without taking history slots.
- The relay validates and forwards Alice's five bytes to Bob. He sends
  `ok`, which the relay forwards to Alice. Bob has no write credit
  left. His final draft `X` remains editable and never reaches the relay.

Alice ends with two history lines, Bob with five. UDP acceptance records
a local send. Independent reception, the two histories and a wire trace
establish delivery for this fixture. The relay accepts only the two
expected guest tuples and fixed text. Traffic is cleartext in an
isolated namespace. The test does not establish a remote user identity.

To run the same Chat model on two separate VMs without a Linux
relay, use the [paired guest profile](../guests/).

## Build and inspect

With the [usual Network compiler](../../../README.md) and a sibling
Cathedral checkout at `6fc011b44ab36de69e11712d486684b43dc1a948`, run

```sh
make -f integrations/cathedral/distribution.mk check CHAT=1
make -f examples/cathedral/Makefile check GUEST=streams DATAGRAM=1 CHAT=1 IP_VERSION=6
make inspect
make -f examples/streams/chat/peer.mk replay
build/inspect/inspect examples/streams/chat/ipv4.pcap \
    --tsv udp.src_port,udp.dst_port,udp.payload --where 'udp.port=18190 || udp.port=18191'
```

The [export](../../../integrations/cathedral/distribution.mk) selects the
committed process and socket libraries. `CHAT=1` leaves the existing
Cathedral Chat package in place. The [builder](../../cathedral/reader.mk)
checks the distribution inputs including the three files in Chat's
model package. A physical driver or lab dependency in Bob's program
fails the check. Replay verifies packet bytes, endpoints and order.
Only the live run checks channel ownership, refusals and history.

## Boot both families

Follow the [guest setup](../../cathedral/#build-the-kernel) to provide
absolute paths to `QEMU`, `OVMF` and `LLVM_BIN`. Set `GUEST_OMEGA` to
the clean historical Omega checkout at
`e1b53fc4de40737f5fd1a0b9bbd7af8f96fcf3e2` with its release compiler.
The existing UEFI kernel needs that revision. Use an ordinary user
with private user and network namespaces, TAP, dnsmasq and TShark.
Run from a clean Network checkout.

```sh
make -f examples/cathedral/Makefile verify-chat
```

This target checks out the pinned Cathedral commit and the current
Network commit in a fresh local lab. It boots kernel smoke, builds the
inspector, and runs IPv4 and IPv6 with the synthetic relay. It retains
the logs and captures under `TMPDIR` or `/tmp`. Keep the source
repositories available while using the shared clones. Look in
`reader-4.log` and `reader-6.log` for the work directories and the
[peer checks](peer.mk). Each run compares the inspector and TShark
on every non-DHCP UDP datagram, including checksum status.

The [IPv4](ipv4.pcap) and [IPv6](ipv6.pcap) traces come from Network
`4a963a9a9fc2cffe8c4df672a4e7b695f1699581` with the above pins.
Each family passed 120 native/Psi comparisons and returned 0. The
supervisor/provider ELF was 425,328 bytes and Bob's image was 40,304
bytes. His 89 exported files and the three Cathedral model files matched
the packager's input digests. In IPv4 the relay received and forwarded
`hello` in frames 14 and 20, then `ok` in 21 and 22. The corresponding
IPv6 frames are 18, 24, 25 and 26.
