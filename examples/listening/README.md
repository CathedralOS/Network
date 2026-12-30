# Accept Linux connections in Cathedral

Run the guest when you need to observe what happens to a paused TCP
client when its listener owner loses authority and a new client
tries to reuse a TCP port after a reset. The Linux clients use
independent kernel TCP sockets. The guest uses [Network sockets](../../stack/sockets/)
on Cathedral's userspace VirtIO driver. All traffic stays on a private
Linux TAP.

## Find the decisions

| Event | Entry point | Check |
| --- | --- | --- |
| Boot | [main.omg](main.omg) | The supervisor verifies it has no NIC. Only its fixed child can operate the device |
| Configure | [interface.omg](../cathedral/service/interface.omg) | Admit the IPv4 lease or IPv6 prefix and probe the address before listening |
| Listen | [session.start](session.omg) | Grant three slots and 64 queued send bytes on scope 1. Allow two pending connections, each with three seconds to reach acceptance |
| Receive | [pump.admit](../cathedral/service/pump.omg) | Pass a sequence number only for a listener. The [socket driver](../../stack/sockets/driver.omg) checks current sockets and control packets before a new SYN |
| Pause or reply | [session.step](session.omg) | Read two bytes from one connection, serve another and wait for its orderly close |
| Revoke | [session.replace](session.omg) | Check accepted byte counts and the unread suffix. Remove the paused socket and listener together |
| Reuse | [session.accept](session.omg) | Verify the changed generations of both reused slots. The old handles cannot accept, cancel or write |
| Reconnect | [session.step](session.omg) | Wait for the [reuse delay](../../stack/sockets/#delay-tcp-reuse-after-forced-teardown) and require the reset client’s exact port |
| Exit | [session.finish](session.omg) | Verify the second grant, two orderly closes and one reset. Revoke the remaining listener and check device release |

The [launch profile](../cathedral/bundle.env) is the existing two-task
profile. The listening task owns the service and its fixed peer policy.
No incoming connection receives an OS capability. The owner is local
to the service. It has no meaning on the wire.

## Replay the checked-in traces

This checks the current [IPv4](reuse4.pcap) and [IPv6](reuse6.pcap) traces
and the original pair with separate source ports. Replay needs no TAP,
running guest or outgoing network operation.

```bash
make inspect
make -f examples/listening/peer.mk replay
build/inspect/inspect examples/listening/reuse6.pcap \
    --tsv tcp.src_port,tcp.dst_port,tcp.flags,tcp.checksum_status,tcp.payload --where tcp
```

## Reproduce on the private device

Prepare [the compiler, kernel and inspector](../cathedral/README.md#build-the-kernel)
and follow [the TAP isolation requirements](../sharing/tap.md). Use
Linux, Bash with TCP redirection and coprocesses, iproute2, dnsmasq,
socat, TShark and QEMU. Set `SOCAT` if socat is outside the search
path. The reference runs used socat 1.8.0.3.
The listener uses dnsmasq only for DHCP or Router Advertisements.
It needs no HTTP server or firewall rules.

```bash
make -C "$NETWORK" -f examples/cathedral/Makefile tap GUEST=listening
make -C "$NETWORK" -f examples/cathedral/Makefile tap GUEST=listening IP_VERSION=6
```

One boot runs per command. [The TAP recipe](../sharing/tap.mk) enters a
fresh user and network namespace and checks the namespace identity,
links and routes before configuring any peer. The socket test checks
isolation again when changing the preferred source and before opening
each connection. If namespace or route checks fail, stop.

| Family | Guest port 18180 | Allowed Linux address | Refused Linux address |
| --- | --- | --- | --- |
| IPv4 | 10.0.2.15 | 10.0.2.2 | 10.0.2.9 |
| IPv6 | 2001:db8:1::15 | 2001:db8:1::2 | 2001:db8:1::9 |

Linux can also form an address from its router advertisement. During
development the guest correctly ignored a connection from that address.
[The clients](peer.mk) now select and verify each intended source in
the private route. The first attempt must time out after sending SYNs
from the refused source. The capture must show no TCP reply to it.
Linux then makes four successful connections and one refused attempt
from the approved address.

1. Send `HOLD`. The task consumes only `HO`. Two bytes remain unread.
2. Send `ONE` followed by a newline. Verify the echo and close. The
   task checks six bytes read, four written and three occupied slots
   at peak. It revokes the grant and reopens the listener for the same
   local owner.
3. Connect a replacement from port 28180. Wait for proof that the old
   socket slot was reused. Write `LATE` and a newline through the still-open first Linux
   socket. No reply may reach that socket. Send `BAD!` through the
   replacement. Require the guest's explicit reset and Linux's read error.
4. Reconnect from port 28180 immediately. Require a silent timeout.
   The listener still has capacity. The exact tuple is held for three
   seconds on the guest's monotonic clock. The guest checks that no
   new child appears and verifies the deadline before reporting release.
5. Reuse port 28180 again. This time the handshake must complete. Send
   `NEW` followed by a newline. Verify the echo and close. The second
   account must show eight bytes read, four written and one cancellation.
   Wait for successful device release and supervisor return 0.

The live check compares the Network inspector's frame numbers, ports,
flags, TCP checksum verdicts and payloads against TShark. The offline
check verifies the payloads and ordering without requiring the same
ephemeral ports or packet numbers. The guest log supplies evidence of
accounting and stale handle denial that packets alone cannot show.

## Limits

The launch accepts only this ordered fixture and a single approved peer.
It uses a fixed port, deterministic test sequence numbers, one input
and one scheduled output per turn, and a 40-second task deadline.
Keep it on the isolated synthetic link. The unresponsive old Linux
connection retains its original source port. The live replacement uses
a different port. The third and fourth successful connections share
both IP addresses and both ports.

The three-second interval exercises the timer in a short guest boot.
It is too short for general use. The packet timestamps use the host
clock. They need not advance at the same rate as the guest clock.

The [portable tests](../../stack/sockets/tests.omg) separately reuse
the exact four-tuple for each family with different initial sequence
spaces. A delayed data segment cannot authorize a new connection or
deliver stale bytes in those tests. Handle generations protect local
references only. A real provider still needs unpredictable sequence
numbers and a [reuse policy](../../stack/sockets/#delay-tcp-reuse-after-forced-teardown)
appropriate to the path.

## Original reference runs with separate ports

[IPv4](ipv4.pcap) and [IPv6](ipv6.pcap) came from Network `bdb4e95fdaec71c1423d2d3365a7e656c6576c4d`,
Cathedral `cca8bf49a568db15db102940f8e359f5017e2a3a` and Omega
`e1b53fc4de40737f5fd1a0b9bbd7af8f96fcf3e2`. These x86-64 boots
used the [same kernel and VirtIO settings](../sharing/tap.md#ipv4-reference-run)
as the sharing guest. Each passed the platform boundary check, 1047
Omega package edges, 32 adapter, 17 socket and seven service comparisons
on native and Psi. The staged source and artifact digests were rechecked
after each run. The platform tree stayed unchanged.

| Trace | First refused SYN | HOLD | Guest FIN | Late data | Guest reset | Final guest FIN |
| --- | --- | --- | --- | --- | --- | --- |
| IPv4 | 10 | 15 | 24 | 31 | 33 | 42 |
| IPv6 | 14 | 20 | 29 | 36 | 38 | 48 |

| Family | ELF bytes | ELF SHA-256 | Staged manifest SHA-256 |
| --- | --- | --- | --- |
| IPv4 | 281968 | `037b6d7b43cc4a5597e2c39d2879b23183f4cf54b2fa74fa45b587c904db91dd` | `6224ddd6b1098f467095358abfa1c5b4c22f0f68404e8e816cadb6bcfb6e06f6` |
| IPv6 | 281968 | `a3cdfa7b0e5ca217d7a141b6190a17ba8e41a5f089ec12a2624a03d1d7123d9d` | `3af5b4ca4d233f05b9d3d4afac07878c221c784b37defab53ac222cd6d2c312b` |

## Reference runs with delayed reuse

[IPv4](reuse4.pcap) and [IPv6](reuse6.pcap) came from Network `d1d39155d8d8a6612729a78406600715ec5e3010`,
Cathedral `cca8bf49a568db15db102940f8e359f5017e2a3a` and Omega
`e1b53fc4de40737f5fd1a0b9bbd7af8f96fcf3e2`. These x86-64 boots
used the [same kernel and VirtIO settings](../sharing/tap.md#ipv4-reference-run)
as the sharing guest. Each passed the platform boundary check, 1047
Omega package edges, 32 adapter, 22 socket and seven service comparisons
on native and Psi. The staged source and artifact digests were rechecked
after each run. The platform tree stayed unchanged.

| Trace | First refused SYN | HOLD | Guest FIN | Late data | Guest reset | Held SYN | Admitted SYN | Final guest FIN |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| IPv4 | 12 | 17 | 26 | 33 | 35 | 38 | 43 | 50 |
| IPv6 | 18 | 23 | 32 | 39 | 41 | 44 | 49 | 56 |

| Family | ELF bytes | ELF SHA-256 | Staged manifest SHA-256 |
| --- | --- | --- | --- |
| IPv4 | 286064 | `d132f357d53b8ffddf17c1423df6f058f780e5201e361df75107a844cf075b02` | `3b24d1dac8ef1fad179de34bcb3c29c40ca6e7f30ff3d4b43d8358819fc0926c` |
| IPv6 | 286064 | `e606b7527e2a0cb8170e6d8c3a171b015e4148645e1f7018ec1dec6d853d1ca2` | `5a0d3a831d3452a18d516592e61f6e0bd16df52f9ee7a11d8e9d23bed6d806c8` |
