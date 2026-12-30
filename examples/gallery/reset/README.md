# Notify Linux when the guest cancels

The [default gallery](../) retires a cancelled socket locally. With
`RESET_ON_CLOSE=1`, a trusted provider may also send one TCP reset.
The application still uses Cathedral CLOSE on its existing authenticated
channel. The other reader keeps its socket, byte budget and deadline.

## Follow an early CLOSE

1. The [HTTP reader](../consumer.omg) can stop before reading its
   preview or decline a document containing an unauthorized link.
2. The [stream provider](../../../integrations/cathedral/streams/#signal-an-early-close)
   checks the broker control result, both grants, clock and endpoint.
   It discards a pending read and calls [socket abort](../../../stack/sockets/service.omg)
   with that owner's handle. A replayed CLOSE cannot submit a second frame.
3. [Transport](../../../stack/transport/stream.omg) can form one RST+ACK
   on an open stream with a current route and usable neighbor. Its
   sequence number covers transmitted data only. The ACK covers the
   contiguous received prefix including bytes still in the receive ring.
4. [The guest provider](../../resources/service/provider.omg) checks that
   time and permissions still allow sending, submits the frame on the
   approved device once and continues servicing both channels. The
   provider retires the final grants on its next turn. An expired
   or revoked grant cannot generate a reset.

This is a best-effort signal. Earlier loss can leave the peer expecting
a different sequence, and the reset itself can be lost. No client
receives a remote delivery guarantee. An orderly FIN exchange produces
no reset. The [tuple reuse rules](../../../stack/sockets/#delay-tcp-reuse-after-forced-teardown)
still apply after forced retirement.

## Reproduce

From Network, replay the six private captures with the inspector
and gzip. Replay requires no guest, live peer or network permission.

```bash
make inspect
make -f examples/gallery/peer.mk replay-reset
```

For the live checks, prepare the [gallery prerequisites](../README.md#reproduce)
and Linux `ss` from iproute2. Use Network's pinned compiler for the
staged check and the [guest toolchain](../../cathedral/README.md#build-the-kernel)
for TAP. This option applies to the original gallery profile only.

```bash
make -f examples/cathedral/Makefile check GUEST=gallery RESET_ON_CLOSE=1 IP_VERSION=6
make -f examples/cathedral/Makefile tap GUEST=gallery RESET_ON_CLOSE=1 IP_VERSION=4
make -f examples/cathedral/Makefile tap GUEST=gallery RESET_ON_CLOSE=1 IP_VERSION=6
```

[The capture check](../connections.mk) requires the exact sequence
and acknowledgment, no payload, good checksums and no subsequent
segment on the reset tuple. It still rejects resets on the guide and
in the original silent captures. [The live checks](../peer.mk) compare
TShark and nginx with the guest counters. Inside each [private namespace](../../sharing/tap.mk)
`ss` samples the stalled Linux socket before the guest cancels, then
checks the tuple again before stopping either peer. The listener must
still be present.

## Cases

| IPv4 | IPv6 | Media GETs | Guide GETs | Media outcome |
| --- | --- | ---: | ---: | --- |
| [Preview](preview-4.pcap.gz) | [Preview](preview-6.pcap.gz) | 2 | 16 | Pause reads with 4096 bytes queued in the guest and cancel under backpressure |
| [Blocked](blocked-4.pcap.gz) | [Blocked](blocked-6.pcap.gz) | 1 | 16 | Reject all links before issuing a child request |
| [Gallery](gallery-4.pcap.gz) | [Gallery](gallery-6.pcap.gz) | 16 | 16 | Reopen the image window and finish both connections with FIN |

The stalled cases require at least one complete guide exchange inside
the media reader's zero-window interval. The test uses the full guide
because a five-link guide completed before the window closed in a
development run. The shorter input remains in the default gallery
suite. Six negative evidence checks rejected swapped silent and reset
captures, a missing persist timer or listener, a retained Linux socket
and a changed guest reset count.

## Observed on the isolated TAP

Network `22938d9ad265004a7f3078f5233d32c66fe6fab6`,
Cathedral `cca8bf49a568db15db102940f8e359f5017e2a3a`,
Chromatic `7ac471bea50a08e12631ebc7dc66afb68a756626250dd72df65a624a455e0213`
and Omega `e1b53fc4de40737f5fd1a0b9bbd7af8f96fcf3e2` produced these
captures. Each 507,248-byte guest ELF passed 104 native/Psi comparisons
during its build. Across six boots nginx and the guest agreed on 134
GETs. All six guide sessions finished. Each cancelled media connection
generated one reset. Both complete galleries generated none.

| Preview | First zero-window packet | Reset packet | Guide responses inside that interval | Linux send queue before reset |
| --- | ---: | ---: | ---: | ---: |
| IPv4 | 86 | 152 | 8 | 4,767 bytes |
| IPv6 | 89 | 176 | 10 | 4,767 bytes |

Both Linux sockets had a persist timer running. After cancellation,
the serving listener remained and the accepted socket was gone. Queue
sizes and timer state are live observations. Packet replay checks the
on-wire interval and closure independently of the Linux socket table.
