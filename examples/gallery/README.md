# Two guest readers discover a gallery

Start at [browse](consumer.omg). Two application tasks fetch different
HTML documents from one nginx service on a private TAP. Each validates
its complete link list before requesting children on the same HTTP/1.1
connection. A third task owns the network device. The guide can finish
requests even when the image reader stops consuming TCP data.

To compare a second visit with a cold fetch, see the
[private cache exercise](reload/). It uses the same two channels and
checks conditional requests against nginx on both address families.
To trace a relative Location from its original response to the next
GET, use the [redirect exercise](redirects/). To notify the peer
when the media reader cancels, see the [reset policy](reset/).

## Follow a request

| Event | Owner and decision |
| --- | --- |
| Start | [main.omg](main.omg) selects the workers. The [launcher](../cathedral/service/tasks.omg) checks a DNS response before either connection starts. Only the provider has the VirtIO-net grant. |
| Open | The [shared provider](../resources/service/provider.omg) grants one socket to each authenticated channel. It chooses the authorized IP address and port 18184. The raw stream grant covers this whole service. |
| Discover | [gallery.omg](../chromatic/navigation/gallery.omg) reads each attribute, resolves it against the document using Chromatic and checks the serialized origin. [Network](../../protocols/url/) independently normalizes the transport target. Their canonical paths must agree. |
| Reuse | [follow](consumer.omg) asks the [HTTP client](../../clients/http/) to close after the next accepted GET when one resource remains. No pipelining or replay after a write failure. A final body requires EOF. |
| Pause | [resource](consumer.omg) begins an image GET, then holds off reads for 240 kernel ticks. The [Cathedral HTTP adapter](../../integrations/cathedral/http/) can finish the pending exchange with deferred reads or cancel it without consuming a byte of that response. |
| Deliver | A single matching Content-Type and status 200 are required. [Chromatic](../chromatic/navigation/document.omg) matches the CSS selector and resolves the body foreground to `#224466`. Each SVG title must equal its own canonical URL. The poster also carries 8192 bytes of checked comment padding. |
| Retire | The provider verifies both accounts, matches all deferred reads to a reply or timeout and revokes the grants. Cancellation retires only the selected flow. The default policy sends no FIN or RST. |

## The local fixture

The [nginx site](nginx.conf) serves the [documents](fixtures.mk) at
`http://omega.invalid:18184`. The media task uses port 41910 and
`/cards/index.html`. The supervisor waits 50 ticks and starts
`/guide/index.html` from port 41911. The same guest binary runs each
case. Only the server inputs change.

| Boot | Requests on media + guide | Expected application outcome |
| --- | ---: | --- |
| `gallery` | 16 + 16 | Both 15-link pages complete and close. The poster fills the receive ring and later resumes. |
| `reordered` | 6 + 6 | Links change order and count. Both readers close early within the same 16-request limit. |
| `preview` | 2 + 16 | The media reader cancels with a full receive ring and rejects a subsequent finish. No following child is sent. Exit 28. |
| `blocked` | 1 + 16 | A foreign final URL rejects all links, including two earlier valid ones. Exit 27. |
| `duplicate` | 1 + 16 | nginx adds a conflicting Content-Type. The media session ends before body delivery. Exit 29. |

Each connection permits 32 queued send bytes, one outstanding GET and
a 4096-byte TCP receive ring. The application uses one 4096-byte
document buffer and reuses one 9216-byte child buffer. The transport
caps a framed response at 16384 bytes. The provider's grant expires
after 18 seconds or earlier if the address expires. Each task has
4000 ticks on the 100 Hz guest clock. The 240-tick pause consumes part
of the original deadline.

### Scope of discovery

This guest accepts an exact HTML subset. A lowercase doctype line
precedes 1–15 lines of `<img src="…">` or
`<link rel="stylesheet" href="…">`, all ending in LF. The input URL
limit is 256 bytes. Absolute and relative links can have fragments.
After normalization the only accepted paths are `/cards/theme.css`
and sibling SVG filenames. The parser rejects credentials, whitespace,
escapes, queries, entities, unknown tags and duplicates after fragment
removal. See the [pure tests](../chromatic/navigation/tests.omg) for
the 15-link boundary and refusal cases.

Chromatic supplies URL resolution, origin serialization, selector
matching and declaration evaluation. The general HTML tokenizer depends
on hosted page allocation. This profile performs no layout, script
execution, rendering or SVG decoding. The fixture uses cleartext,
fixed test TCP initial sequences and no upstream network. See
[guest TLS requirements](../cathedral/tls.md).

## Reproduce

From the Network root, replay the selected traces without a guest,
Chromatic checkout or network access.

```bash
make inspect
make -f examples/gallery/peer.mk replay
```

For the guest, prepare the [pinned sibling checkouts](../chromatic/README.md#check-without-a-guest).
Run the staged check with Network's compiler. Then use the
[guest compiler and kernel](../cathedral/README.md#build-the-kernel),
the [TAP prerequisites](../sharing/tap.md), nginx and TShark as a
regular user.

```bash
make -f examples/cathedral/Makefile check GUEST=gallery IP_VERSION=6
make -f examples/cathedral/Makefile tap GUEST=gallery IP_VERSION=4
make -f examples/cathedral/Makefile tap GUEST=gallery IP_VERSION=6
```

The [runner](../sharing/tap.mk) creates fresh user and network
namespaces for every boot. It requires a private loopback and TAP with
only the direct subnet routes. There is no bridge, default route or
host resolver. Each run prints a private work directory. Look in
`build/network-guest/` for `build.txt`, serial logs and captures.

The [guest recipe](../cathedral/guest.mk) stages this profile under
`/tmp/guest.XXXXXXXX`. The component receipt repeats each source's
absolute path. A trial from a longer work directory produced a
71,230-byte receipt across 357 inputs, exceeding Cathedral's
[65,536-byte linker limit](https://github.com/CathedralOS/Cathedral/blob/cca8bf49a568db15db102940f8e359f5017e2a3a/tools/packaging/user/linker/parse.omg).
With the same inputs a shorter root produced 59,482 bytes. If `/tmp`
disallows execution, set `GALLERY_ROOT` to a short, absolute, writable
directory on an executable mount. All sources and hash checks remain
enabled.

## Check progress from the wire

[Capture checks](capture.mk) verify DNS, peer addresses, TCP checksums,
window updates and FIN exchanges. The inspector compares every request
byte and exports each complete response for comparison with the site.
A cancelled connection must fail object export. Its wire prefix must
contain the complete document and, for `preview`, exactly 4096 bytes
of the following framed response. That prefix includes headers.

[Live checks](peer.mk) compare the ordered targets with TShark and the
nginx connection request numbers. At least one complete guide request
and its paired 200 response must occur after the image receiver advertises
zero and before any reopening. For a cancelled preview, no reopening
appears in the trace. A successful server write alone cannot prove body
delivery. The guest's socket accounts must charge the consumed document
only, excluding the entire unread preview.

## Recorded boots

[Network 5e1fde6](https://github.com/CathedralOS/Network/commit/5e1fde60e50e01f4c0264d50b20ccdf37339fd77)
ran with Cathedral `cca8bf49a568db15db102940f8e359f5017e2a3a`, Omega
`e1b53fc4de40737f5fd1a0b9bbd7af8f96fcf3e2` and Chromatic
`7ac471bea50a08e12631ebc7dc66afb68a756626250dd72df65a624a455e0213`.
Each address family passed 95 native and Psi comparisons before
packaging. The host used Linux 6.18.64, UID 1000, QEMU 10.0.13 under
TCG with one Haswell CPU and 256 MiB, dnsmasq 2.91, nginx 1.26.3 and
TShark 4.4.19. Both guest ELFs occupied 494,960 bytes.

Each pair of packet numbers marks the first zero window and the first
subsequent positive window on port 41910. Guide completions count
TShark request and response pairs strictly within that interval, or
through capture end for a cancelled preview. Packet numbers vary with
scheduling. The live checks require progress without prescribing a
particular schedule.

| Input | IPv4 packets | Pairs | IPv6 packets | Pairs |
| --- | --- | ---: | --- | ---: |
| Gallery | [63–197](gallery-4.pcap) | 15 | 67–187 | 14 |
| Reordered | 58–123 | 6 | [56–123](reordered-6.pcap) | 6 |
| Preview | 48 to end | 16 | [90 to end](preview-6.pcap) | 12 |

The [foreign link](blocked-4.pcap) and [duplicate type](duplicate-6.pcap)
captures each contain a single media GET and all 16 guide GETs.
Across all ten boots nginx recorded 192 requests on 20 connections.

For the full gallery, the media socket wrote 1374 bytes and delivered
13513, and the guide wrote 1361 and delivered 5288. Each HTTP session
occupied 4088 bytes. Provider session and endpoint structures totalled
158120 bytes, excluding scratch storage. The
[resource counters](../resources/README.md#recorded-runs) include kernel
work and waits. Times below show charged CPU and elapsed microseconds
for overlapping tasks from a single full-page run per family.

| IP | Supervisor and guide | Provider | Media |
| --- | ---: | ---: | ---: |
| IPv4 | 245104 / 10356951 | 3467320 / 10316319 | 194136 / 4799918 |
| IPv6 | 344934 / 8241361 | 4942294 / 8174812 | 243618 / 6653086 |
