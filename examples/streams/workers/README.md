# Cancel a waiting Chat task during a download

A single Cathedral guest launches [Chat](../chat/process/) and an
[HTTP reader](../../resources/reader/) as distinct programs. Run this
example to see which bytes survive a cancellation, who can stop each
task, and whether the other program can keep its connection.

## Who owns what?

The [supervisor](main.omg) starts the [provider](provider.omg), checks
the DNS answer for `omega.invalid`, then launches the two workers. The
provider alone holds VirtIO-net. Each worker gets a clock and two
unidirectional channel endpoints, with no launch loans. The supervisor
checks that closing any of the eight moved handles now returns
`BAD_HANDLE`. It can still cancel and collect the tasks it started.

Each worker has one approved peer in a private Linux namespace. Both
grants expire at the earlier of 24 seconds or the address deadline.
The limits count all accepted application bytes, including malformed
datagrams and HTTP headers.

| Worker | Guest and peer ports | Write limit | Read limit |
| --- | --- | ---: | ---: |
| Chat | UDP 41931 to 18191 | 6 | 42 |
| Reader | TCP 41910 to 18184 | 96 | 16384 |

The provider services each active channel once per turn. The reader
sends one request for `/asset`. nginx serves the fixed 8192-byte body
at 2048 bytes per second. The reader checks the status, response
contents and orderly close. Both worker programs check that they have
no device handle. Each successful boot must reclaim all three children,
both grants and the TCP connection.

## Two outcomes

- In `WORKERS=both` the [UDP peer](../datagrams/peer/chat.omg)
  receives `hi`, sends a line containing a control byte and then a
  35-byte line. Chat rejects both, replying `?` after each. It records
  the next line `hello`, sends `ok`, and keeps an unsent draft after
  exhausting its write allowance.
- In `WORKERS=cancel` the same peer receives `hi` and withholds its
  reply. The provider requires at least one 100 ms read timeout, a
  fresh pending Chat read and 3072 to 8191 HTTP bytes delivered
  through the socket API. Both sockets must still be active. The
  provider [signals](control.omg) the supervisor over the private
  control channel after the DNS conversation has closed. It waits up
  to one second for confirmation that the supervisor cancelled and
  collected Chat. Then it revokes Chat's grant and requires a write
  of `ok` on the old socket to be denied, even with four bytes of
  credit remaining. The reader finishes on the same TCP stream.

The staged callers supply fixed requests and check their own replies.
A grant constrains endpoints and byte counts. It does not authenticate
the Linux peer or inspect the text of arbitrary requests. This example
uses synthetic cleartext traffic only. It leaves desktop and Store
applications unchanged.

## Run the checks

From the Network root with [the ordinary compiler](../../../README.md)
and a sibling Cathedral checkout at
`6fc011b44ab36de69e11712d486684b43dc1a948`, run

```sh
make -f examples/cathedral/Makefile check GUEST=streams DATAGRAM=1 WORKERS=cancel IP_VERSION=6
make inspect
make -f examples/streams/workers/peer.mk replay
```

The staged check compiles the supervisor and provider. Replay checks
the four captures with `inspect`, including exact UDP messages and
checksums, the complete GET, object bytes and both FINs. It cannot
show IPC ownership, cancelled tasks or denied calls.

For live checks, follow the [guest setup](../../cathedral/#build-the-kernel)
for absolute paths to `QEMU`, `OVMF` and `LLVM_BIN`. Use an ordinary user
with user and network namespaces, TAP, dnsmasq, nginx and TShark.
Set `GUEST_OMEGA` to a clean Omega checkout at
`e1b53fc4de40737f5fd1a0b9bbd7af8f96fcf3e2` with its release binary.
That compiler is needed by the UEFI kernel. Run from a clean Network
checkout.

```sh
make -f examples/cathedral/Makefile verify-workers
```

The [boot target](../../cathedral/reader.mk) creates local shared clones
under `TMPDIR` or `/tmp`, so keep their sources available. It runs
kernel smoke, builds the inspector and boots both profiles over each IP
family. Each worker gets its own Cathedral export, component input
check and ELF receipt. Read `workers-<profile>-<family>.log` for the
guest and worker directories. The [peer checks](peer.mk) compare the
inspector against TShark on every TCP segment and non-DHCP UDP packet
and require both application outcomes, peer transcripts, access log
and a zero kernel return.

## Recorded runs

These traces use Network `e866c29647412a1b865ce563a7687c7049450bbf`
with the pinned kernel and compiler above. Both Chat and the HTTP
reader used identical ELF sizes across the four runs, 40,304 and
93,552 bytes respectively. The supervisor/provider image was 425,328
bytes for `both` and 429,424 for `cancel`. Each run passed 121
native/Psi comparisons.

| Trace | UDP greeting | TCP SYN and GET | HTTP bytes and UDP timeouts before cancellation |
| --- | ---: | --- | --- |
| [IPv4 both](both-4.pcap) | 16 | 14 and 18 | No cancellation |
| [IPv4 cancel](cancel-4.pcap) | 17 | 15 and 18 | 3656 and 9 |
| [IPv6 both](both-6.pcap) | 20 | 18 and 22 | No cancellation |
| [IPv6 cancel](cancel-6.pcap) | 17 | 18 and 21 | 3656 and 9 |
