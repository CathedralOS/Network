# Resume a guest download with If-Range

A device-free [Cathedral worker](../download.omg) reads a 16,421-byte
binary object over HTTP/1.1 with a single 4096-byte destination.
The second application reads an 8192-byte rate-limited asset on an
independent socket. A third task owns the device and grants each
worker one TCP connection to nginx at port 18184.

This is a cleartext interoperability test on the isolated TAP. A raw
stream grant covers the endpoint. The [HTTP client](../../../clients/http/)
enforces the origin and representation checks. The static ETag does
not authenticate the content or provide integrity on an untrusted link.

To continue the same transfer after losing the first socket, see
[resume after grant expiry](resume.md). It exercises two grants on
one application channel and refuses a mismatched ETag on a 206.

## Follow a read

1. Use a fresh [Download](../../../integrations/cathedral/http/#resume-a-download)
   with `http://omega.invalid:18184/records.bin` and the known total.
   A trial with an unapproved origin leaves all five requests available.
2. Request `bytes=0-4095`. Check the returned 206, Content-Range,
   exact length and strong ETag before exposing a byte. The worker
   verifies each block against its own binary pattern. It retains only
   the latest block and the committed offset.
3. After the first successful interval, park for 120 guest ticks while
   the independent worker can still read. Resume the same HTTP
   connection with If-Range. A successful run reads three more
   4096-byte blocks, then the last 37 bytes with Connection: close.
4. A failed response retires only this session. The [provider](../service/provider.omg)
   can send one reset on deliberate cancellation. The other task must
   still finish its full asset and orderly TCP shutdown.

Each worker has at most 32 bytes of send credit and 65536 bytes per
second. Both grants expire after at most 18 seconds. The HTTP reader
bounds each individual response, including framing, to 16384 bytes.
The inspector reconstructs the full transfer for comparison. The guest
does not need to retain a second copy of the entire representation.

## Compare three outcomes

[nginx](nginx.conf) serves two private static files. For reproducibility,
the original file has a fixed modification time, producing the strong
ETag `"6553f100-4025"`. In the replacement case the presence of an
If-Range header selects a second file with another timestamp and size.
nginx performs the normal validator comparison. No timing race is needed.

| Mode | Responses for the download | Bytes accepted | Exit |
| --- | --- | ---: | ---: |
| `ranges` | Five 206 responses for the same representation | 16421 | 0 |
| `replacement` | One 206 then a 200 containing all eight replacement bytes | 4096 | 66 |
| `missing` | One 206 without an ETag | 0 | 65 |

The eight replacement bytes can reach the guest and the HTTP reader.
They never enter the application's destination. The missing-validator
case checks the untouched destination and an empty checkpoint.

## Run on both families

Use the [guest build](../../cathedral/README.md#build-the-kernel)
and [isolated TAP prerequisites](../../sharing/tap.md) with nginx,
TShark and the local inspector. The lab has no public route or host
bridge. Each boot gets a fresh network namespace.

```bash
make -f examples/cathedral/Makefile tap GUEST=resources DOWNLOAD=1 IP_VERSION=4
make -f examples/cathedral/Makefile tap GUEST=resources DOWNLOAD=1 IP_VERSION=6
```

Inspect `build/network-guest/MODE.log`, `MODE.pcap` and
`MODE/access.log` in the directory printed by each command. The
[checker](peer.mk) compares every URL, range, If-Range, returned tag,
connection request number and byte count with the nginx log.
It compares HTTP completion packet numbers and sizes to TShark and
verifies the TCP checksums independently.

## Compare two grants

To let only the download use the local route MTU, repeat the two TAP
commands with `PATH_MSS=1`. The [trusted provider](../service/provider.omg)
selects the [route policy](../../../integrations/cathedral/streams/#size-segments-to-the-route)
before OPEN. The worker cannot select it. With a 1500-byte local route
the download SYN advertises 1460 bytes over IPv4 or 1440 over IPv6.
The concurrent asset keeps its 536-byte MSS in every run. Both clients
keep 32-byte write credit and the same HTTP and cancellation policy.

The `Network download account` marker lists enabled opens for the
download and asset, download bytes written and read, asset bytes read,
then the two cancellation counts. Reads include headers. For a complete
download the expected counters are `1 0 664 17801 8412 0 0`. Both
refusals end in `1 0` cancellations. A cancelled application may have
read fewer bytes than were captured. All six runs below read the full
responses before committing or refusing them.

Four fresh builds used Network `38e1943b8aabdac2c57505d468ec1fb794aaf91e`,
Cathedral `cca8bf49a568db15db102940f8e359f5017e2a3a` and Omega
`e1b53fc4de40737f5fd1a0b9bbd7af8f96fcf3e2`. Each passed 124 native and
interpreter comparisons and produced a 499056-byte ELF. The inspector
used Omega `b74e4359739bf9552b03f121240c735c51a1c224`.
The table counts server data segments on port 41911 including
retransmissions. The default column comes from rerunning the original
profile at the same revision. The `path-` captures preserve the
route-sized observations. These counts depend on ACK timing, window
credit and packet loss.

| Family | Case | Default segments | Route segments | HTTP bytes written / read | Reset frame |
| --- | --- | ---: | ---: | ---: | ---: |
| IPv4 | ranges | 38 | 14 | 664 / 17801 | — |
| IPv4 | replacement | 11 | 6 | 238 / 4620 | 90 |
| IPv4 | missing | 10 | 3 | 104 / 4347 | 48 |
| IPv6 | ranges | 37 | 18 | 664 / 17801 | — |
| IPv6 | replacement | 10 | 8 | 238 / 4620 | 85 |
| IPv6 | missing | 9 | 5 | 104 / 4347 | 65 |

The original verifier rejected the IPv6 missing-validator trace.
[Frame 71](path-missing-6.pcap.gz) repeats the last 27 bytes from
frame 58 after the reset at frame 65. The revised check counts that
late copy separately and adds no bytes to the stream. It verifies the
server payload, sequence, ACK, flags and window against an earlier
segment. Changing any one fails replay. The live evidence, including
guest accounting and the independent nginx and TShark checks, was
rechecked against the same files.

## Replay

```bash
make inspect
make -f examples/resources/download/peer.mk replay
read -r asset page reset repeats bytes <build/guest-download-ranges-6.flows
build/inspect/inspect build/guest-download-ranges-6.pcap --follow "$page" --large --objects
```

The [sequence check](sequence.awk) accepts retransmitted payload only
when its bytes agree and counts it once. It refuses gaps and conflicts.
The [reply check](replies.awk) verifies headers and exact binary bytes.
For a complete session, inspector exports and joins all five objects.
For a reset, it refuses complete object export. The earlier response
bytes remain evidence. A capture alone cannot show whether an
application accepted those bytes. The live guest markers supply that
decision.

## Earlier default captures

Both fresh builds used Network
`63e2dd8885294a93e1aa6664f5167ab10ab9abee`, Cathedral
`cca8bf49a568db15db102940f8e359f5017e2a3a` and Omega
`e1b53fc4de40737f5fd1a0b9bbd7af8f96fcf3e2`. Each passed 108 staged
native and interpreter comparisons. The captures preserve the exact
repeats observed across both streams in each isolated boot. Frame
numbers and retransmissions may differ in another run.

| Family | Case | Asset SYN | Download SYN | Reset | Repeated segments | Repeated bytes |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| IPv4 | ranges | 16 | 18 | — | 3 | 1416 |
| IPv4 | replacement | 15 | 17 | 100 | 2 | 880 |
| IPv4 | missing | 15 | 17 | 59 | 0 | 0 |
| IPv6 | ranges | 19 | 21 | — | 1 | 440 |
| IPv6 | replacement | 19 | 21 | 94 | 0 | 0 |
| IPv6 | missing | 19 | 21 | 72 | 0 | 0 |
