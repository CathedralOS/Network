# A guest loads resources over one HTTP connection

Begin at the [consumer](consumer.omg). It follows a manifest URL and
retrieves two resources using the
[Cathedral HTTP client](../../integrations/cathedral/http/). A second
task independently loads an 8192-byte asset. Only the
[provider](service/provider.omg) has access to the network device.

The [standalone reader](reader/) gives that second task its own ELF
built from a committed source export. It verifies every byte of the asset
and refuses a changed final byte while the first task keeps working.

For one name, one application channel and one approved request, see
[DNS and HTTP service grants](dns/dispatch/). The provider verifies
the exact request and independently checks the delivered DNS reply. For a
fixed asset retrieved from an HTTPS origin by Linux, see the
[isolated gateway](gateway/). The guest link stays cleartext.

To send a representation, the [binary PUT example](upload/) writes
8192 bytes to nginx while the other reader fetches an asset. Replay
an actual retransmission and compare a 409 with an early 413.

For a representation larger than one response buffer, use the
[conditional interval example](download/). It pauses after the
first 4096 bytes and refuses to append a changed representation.

For one authorized retry when a UDP answer is truncated, see
[DNS over TCP](dns/). The client keeps the same channel and checks
the destination independently before either HTTP connection opens.
For later HTTP sessions under the same DNS authority, follow the
[answer lifetime experiment](dns/renewal.md) through expiry, a new
parent grant and an unauthorized destination.

The [Chromatic gallery](../gallery/) uses the same service with two
independent document readers, up to 32 GETs and an unread image.

## What the application sees

The [launcher](../cathedral/service/tasks.omg) starts the same ELF
three times. The supervisor verifies a DNS answer for `omega.invalid`
and starts the other reader. The provider attaches one stream permit to
each authenticated channel. At most one socket and 32 queued send bytes
per client are available. An attempt expires after 18 seconds or
earlier on address expiry. All three tasks have a 4000-tick deadline
on the reference kernel's 100 Hz clock.

| Guest port | Session and observable outcome |
| --- | --- |
| 41910 | GET `/asset` asks for close. The reader checks 1024 copies of the eight bytes `resource` and EOF. nginx limits delivery to 2048 bytes per second. |
| 41911 | GET `/manifest` returns the absolute stylesheet URL. The client checks that another origin and a change to HTTPS are both denied locally. It fetches `/theme.css`, then `/badge.svg?theme=blue`, and checks the CSS, SVG and closure. |

[nginx](nginx.conf) serves both connections on port 18184. The GETs
require multiple writes. Request bodies are empty. In the normal
`resources` boot the guest queues exactly 96 and 272 HTTP request bytes
respectively. Both connections end with a complete FIN exchange.
A second boot, `encoded`, adds a gzip Content-Encoding field to the
manifest. The [session policy](../../clients/http/) rejects content
coding. The client retires that connection after queuing 80 request
bytes, leaves the manifest buffer untouched and refuses another GET.
Cancellation discards local socket state without sending a reset. The
independent asset must still complete.

The raw stream permit covers the entire synthetic HTTP service. The
application enforces the origin. The provider enforces the peer address
and port. The guest runs cleartext HTTP only, with fixed test TCP initial
sequences and no upstream resolver.

## Replay the captures

```bash
make inspect
make -f examples/resources/peer.mk replay
```

Replay covers the four baseline runs below and three timing cases,
[a delayed ACK](delayed-4.pcap), [a repeated SYN+ACK](retry-6.pcap)
and [two waiting readers](pending-6.pcap).
[The checks](peer.mk) examine DNS, addresses, TCP checksums, short writes
and connection closure. The inspector reconstructs exact requests and
response objects in the completed flows. In the cancelled flow it
checks only the captured bytes and refuses to export an object from an
incomplete stream. The live checks also compare the nginx access log
and TShark request targets. A packet trace alone cannot establish client
grant checks, buffer contents or successful cleanup.

## Boot in a fresh Linux namespace

Prepare the [kernel, inspector and guest compiler](../cathedral/README.md#build-the-kernel)
and the [TAP prerequisites](../sharing/tap.md). Use dnsmasq with DHCP
and router advertisements, nginx, TShark and QEMU. There are no loss
rules in this example. Start as a regular user with the ability to
create private user and network namespaces.

```bash
make -C "$NETWORK" -f examples/cathedral/Makefile tap GUEST=resources IP_VERSION=4
make -C "$NETWORK" -f examples/cathedral/Makefile tap GUEST=resources IP_VERSION=6
```

The [runner](../sharing/tap.mk) checks that its network namespace differs
from the parent, starts with only loopback and has no routes. It creates
a TAP with no bridge or default route. It verifies both interfaces and
the direct subnet before launching the peers and after QEMU exits.
IPv4 uses guest `10.0.2.15` and Linux `10.0.2.2`. IPv6 uses
`2001:db8:1::15` and `2001:db8:1::2` plus the link-local subnet.
The host limits each QEMU invocation to 110 seconds.

Each command prints a new work directory. Under `build/network-guest/`
look for `build.txt`, `resources.log`, `encoded.log` and both PCAPs.
Each per-mode directory contains the server access log, interface and
route snapshots, inspector results, TShark output and `observed.costs`.

## Waiting for work

The [consumers](consumer.omg) request a bounded wait for each response
read. See [simultaneous readers](reading.md) to force both requests to
wait at the same time and compare traffic with immediate reads.

The [provider](service/provider.omg) waits for a client message or a
timer after an idle turn. The [comparison guide](waiting.md) explains
how to measure CPU use, latency, and progress on both channels.
[Raw timings](timing.tsv) cover 32 guest runs.

## Recorded runs

[Network 9130d7e](https://github.com/CathedralOS/Network/commit/9130d7e521dfcf6df74a3e78acc6dc039d0cbef9)
used Cathedral `cca8bf49a568db15db102940f8e359f5017e2a3a` and Omega
`e1b53fc4de40737f5fd1a0b9bbd7af8f96fcf3e2`. Linux 6.18.64 ran
QEMU 10.0.13 with one emulated Haswell CPU under TCG and 256 MiB guest
memory. The host user was UID 1000 with root mapped inside each
temporary user namespace. Peers used dnsmasq 2.91, nginx 1.26.3 and
TShark 4.4.19. Each family ran 76 native and Psi comparisons before
packaging.

| Capture | Exit | SYN records, asset and page | Supervisor CPU / elapsed µs | Provider CPU / elapsed µs | Asset CPU / elapsed µs |
| --- | ---: | --- | ---: | ---: | ---: |
| [IPv4](resources-4.pcap) | 0 | 16, 30 | 79520 / 8276240 | 8050581 / 8196201 | 102557 / 2960652 |
| [IPv4 coding refusal](encoded-4.pcap) | 26 | 15, 21 | 101002 / 14883975 | 14097694 / 14787070 | 547953 / 5707191 |
| [IPv6](resources-6.pcap) | 0 | 20, 32 | 219895 / 4973741 | 4566576 / 4872720 | 115708 / 2813204 |
| [IPv6 coding refusal](encoded-6.pcap) | 26 | 18, 28 | 109342 / 5760328 | 5393465 / 5653300 | 173732 / 3540958 |

[Costs](service/costs.omg) samples the kernel clock around the task dispatcher.
Role 0 is the supervisor including DNS and the manifest, role 1 is the
provider and role 2 loads the asset. CPU includes kernel work charged
to that task. Elapsed time includes waits. The clocks overlap across
tasks. These measurements depend on emulation and host scheduling.

Each row of `observed.costs` contains the role, charged CPU in
microseconds, elapsed microseconds, selected state size in bytes,
then the private pages, shared pages and channels charged just before
task return. See the kernel's
[clock and resource counters](https://github.com/CathedralOS/Cathedral/blob/cca8bf49a568db15db102940f8e359f5017e2a3a/source/kernel/core/session/time_resources.omg).
The [launch](../sharing/bundle.env) allows 128 private pages and
four shared pages per task.

Both ELFs occupied 404848 bytes. The provider's broker session and two
stream endpoints totalled 157928 bytes by Omega `size_of`. Each HTTP
session was 4088 bytes. A GET also uses a 16384-byte scratch buffer and
the client supplies the body space. These are selected data structures.
Stack frames, runtime storage, page tables and the kernel's VirtIO pool
are outside those sizes. All three sampled resource charges were zero
for all roles at return. They do not measure peak usage.

In these baseline runs the provider polled the device and both channels.
It spent most of its elapsed time on CPU, including while nginx was
rate-limiting the asset.
The four samples illustrate that cost. They were collected on a shared
host with both IP families running concurrently. Use repeated runs under
controlled load for performance comparisons.
