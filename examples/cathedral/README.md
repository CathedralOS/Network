# A routed network client in Cathedral

The program runs as two userspace tasks on x86-64. The supervisor has
no network device. It sends one DNS request and one HTTP request over
two scoped Cathedral broker flows. Only the provider has the VirtIO-net
grant. Network supplies DHCP, address probing, routes, ARP, IPv4, UDP,
DNS, TCP retransmission and HTTP framing. The sample uses the packages
from **this checkout** without changing their implementations.

| Event | First decision |
| --- | --- |
| Build a separate application ELF | [Standalone HTTP reader](../resources/reader/) uses Cathedral's distribution directories and one authenticated provider channel |
| Send a Chat draft | [Two conversations](../streams/chat/) use the existing Chat model, reject malformed datagrams and retain refused edits |
| Serve an asset between VMs | [Paired HTTP guests](../streams/guests/http.md) refuse one path, reopen a zero window and verify all bytes and both closes |
| Send a message between VMs | [Paired Chat guests](../streams/guests/) exchange two approved drafts over a private Ethernet link without TAP |
| Launch two separate workers | [Chat and HTTP](../streams/workers/) run in distinct programs. Cancelling a waiting Chat task leaves a download active |
| Start the fixed request | [main.omg](main.omg) supplies the fixture name and HTTP bytes |
| Share a device across two applications | [Independent readers](../sharing/) check per-socket credit, cancellation and cleanup |
| Reconnect after unanswered TCP probes | [Idle streams](../streams/#reconnect-after-a-timeout) verify typed timeout, replay rejection and a separate blocked reader |
| Recover a missing write before the regular timeout | [Tail probes](../streams/#recover-a-lost-write) check grant selection, Linux packet loss and exact echo delivery |
| Read and write bytes through a broker | [Stream clients](../streams/) reconnect, shut down and cancel from two device-free tasks |
| Resolve a name in the app and authorize one GET | [Scoped service](../resources/dns/dispatch/) checks the exact request and refuses stale, aliased and unapproved answers |
| Resume a binary download | [Two concurrent grants](../resources/download/#compare-two-grants) use independent segment limits and isolate cancellation |
| Upload and read back binary data | [Guest PUT](../resources/upload/) checks short writes, one lost segment and two refusals against nginx |
| Fetch several resources on a persistent HTTP connection | [Guest HTTP client](../resources/) follows a manifest and measures each task's CPU and memory |
| Discover linked resources in two documents | [Chromatic gallery](../gallery/) validates links and holds a TCP window closed while another task keeps fetching |
| Follow a redirect or inspect a refused hop | [Guest redirect chains](../gallery/redirects/) include the exact request paths and independent guide progress |
| Use a connected UDP socket from a guest task | [Datagram clients](../streams/datagrams/) check DNS answers, empty messages, source restrictions and queue limits |
| Observe an unauthenticated server clock | [SNTP worker](../streams/sntp/) compares a stratum-8 response and an alarm while a second task resolves DNS |
| Supply a public request token through another task | [Optional serial handoff](../streams/sntp/token/) uses one separate lease and refuses malformed, zero or absent replies |
| Accept Linux clients on a private TAP | [Listening guest](../listening/) verifies concurrent streams, revocation, slot reuse and reset |
| Wait for two resources | [Concurrent guest](../concurrent/) verifies one reply while the other socket is pending |
| Recover from a truncated DNS answer | [One TCP retry](../resources/dns/) reuses the permitted peer and verifies the entire record before HTTP |
| Reuse an approved DNS answer | [DNS renewal](../resources/dns/renewal.md) tests expiration, grant replacement and a changed address |
| Reproduce DNS loss | [The loss lab](#drop-dns-replies) counts namespace drops, retries and socket release |
| Consume a live stream | [EventSource guest](../events/) dispatches an event before EOF and resumes with the committed ID |
| Start with a URL | [Optional Chromatic entry](../chromatic/) follows a redirect and scopes a cookie to the stylesheet |
| Enter a guest task | [Shared service](service/entry.omg) checks the device grant and dispatches the role |
| Follow the IPC exchange | [Service map](service/) links the client, platform control protocol, provider and socket pump |
| [Socket service](../../stack/sockets/) | Reusable queue limits, timers, readiness and teardown shared with Linux peer tests |

The rest of this guide uses the fixed request. Only the exact A
query for `omega.invalid` and `GET /stream` are admitted.
The returned address must be the allowed gateway, 10.0.2.2.
The provider checks this independently before opening TCP. The endpoint
writes the request once. The provider deliberately omits the first
resulting data frame before VirtIO submission and requires a TCP retry.
Only the retransmission is visible in the capture.

The [Cathedral control API](https://github.com/CathedralOS/Cathedral/pull/1143)
binds one dedicated service to the authenticated channel. The provider
chooses the caller, listener, grants and operation order. The client
sends `OPEN` with a zero handle and tags each page and acknowledgment
with the returned flow. The provider retains that handle for the entire
operation. The client sends `CHECK`, then `CLOSE`, and requires a
second `CHECK` on the retired handle to be denied. An ambiguous control
reply or timeout ends the exchange.

After opening the HTTP flow, the client deliberately sends a valid
request page tagged with the retired DNS handle. The provider must
drop it without charging a single byte. The client then checks the
active handle and sends the same request on that handle. Only that
second page can cause a TCP connection. Each HTTP boot checks both
retired handles and the stale-page event in the serial log.

Each exchange in the default profile permits one socket for the authenticated owner, a
1200-byte socket send budget and one broker flow. The broker allows at
most 1200 queued bytes and 2400 bytes per second for DNS or 9216 for
HTTP. The 8252-byte HTTP response exceeds both a single broker page
payload and the TCP endpoint's 4096-byte receive window. The provider
reads up to 1200 bytes per page and waits for the client to acknowledge
the cumulative byte and page counts before delegating the next page.
The client feeds each prefix to the HTTP parser. It checks all 8192
body bytes after receiving the final counts from the provider. The
provider also checks its socket accounting and verifies that old handles
cannot send after revocation.

The guest has a 30-second deadline, a limit of 64 response pages and an
8448-byte total response cap. The QEMU network uses a reserved address,
fixed ports, a pinned gateway, clock-derived identifiers, unauthenticated
DNS and cleartext HTTP. The TCP peer must finish with FIN. A long-running
provider would need ongoing lease supervision, neighbor replies and
scheduling across clients. See [guest HTTPS requirements](tls.md) for
the measured TLS provider size and missing runtime capabilities.
The [optional gateway](../resources/gateway/) verifies a single
HTTPS origin on Linux and serves the guest over cleartext HTTP.

## Check and replay without QEMU

With Network's regular Omega compiler and a sibling Cathedral checkout,
run `make source-check` for compilation and `make integration` for
the guest captures. The [sample check](Makefile) exports just the
required Cathedral packages at the sibling's HEAD to a temporary directory,
creates a detached snapshot there and runs `--check --verify` on the staged
app. It does not change the source checkout. CI checks Cathedral revision
`6fc011b44ab36de69e11712d486684b43dc1a948` this way. CI also checks
the direct sibling build, runs Cathedral's broker tests and builds all
six host utilities and their native self-tests in a fresh archive. Use the
same sibling names and revision for the commands below.

```bash
timeout 180 omega --check --verify --target linux_x86_64 examples/cathedral/build.omg </dev/null
timeout 240 omega build --compare-tests --build-dir build/cathedral-broker ../Cathedral/source/platform/services/network/build.omg </dev/null
make -f examples/cathedral/Makefile check
make -f examples/cathedral/Makefile check-tools
make -f examples/cathedral/Makefile check GUEST=sharing IP_VERSION=6
make -f examples/cathedral/Makefile check GUEST=listening IP_VERSION=6
make -f examples/cathedral/Makefile check GUEST=streams IP_VERSION=6
make -f examples/cathedral/Makefile check GUEST=streams IDLE=1 IP_VERSION=6
make -f examples/cathedral/Makefile check GUEST=streams TAIL=1 IP_VERSION=6
make -f examples/cathedral/Makefile check GUEST=streams ACCEPT=1 IP_VERSION=6
make -f examples/cathedral/Makefile check GUEST=streams DATAGRAM=1 IP_VERSION=6
make -f examples/cathedral/Makefile check GUEST=streams DATAGRAM=1 CHAT=1 IP_VERSION=6
make -f examples/cathedral/Makefile check GUEST=streams DATAGRAM=1 WORKERS=cancel IP_VERSION=6
make -f examples/cathedral/Makefile check GUEST=streams SNTP=1 IP_VERSION=6
make -f examples/cathedral/Makefile check GUEST=streams SNTP=1 CLOCK_TOKEN=1 IP_VERSION=6
make -f examples/cathedral/Makefile check GUEST=streams MQTT=1 IP_VERSION=6
make -f examples/cathedral/Makefile check GUEST=streams MQTT=1 MDNS=1 IP_VERSION=6
make -f examples/cathedral/Makefile check GUEST=resources IP_VERSION=6
make -f examples/cathedral/Makefile check GUEST=resources DOWNLOAD=1 IP_VERSION=6
make -f examples/cathedral/Makefile check GUEST=resources DOWNLOAD=1 PATH_MSS=1 IP_VERSION=6
make -f examples/cathedral/Makefile check GUEST=resources DOWNLOAD=1 PATH_MSS=1 RESUME=1 IP_VERSION=6
make -f examples/cathedral/Makefile check GUEST=resources SERVICE=1 IP_VERSION=6
make -f examples/cathedral/Makefile check GUEST=resources SERVICE=1 REFUSALS=1 IP_VERSION=4
make inspect
make -f examples/cathedral/Makefile replay
build/inspect/inspect examples/cathedral/allowed.pcap --follow 14 --full --http
build/inspect/inspect examples/cathedral/altered.pcap --follow 14 --objects
build/inspect/inspect examples/cathedral/refused.pcap --tsv dns.id,dns.answer.a,dns.answer.ttl \
    --where 'dns.qname=omega.invalid'
```

| Capture | DNS answer in record 11 | TCP and HTTP | Guest result |
| --- | --- | --- | --- |
| [Allowed](allowed.pcap) | 10.0.2.2 | HTTP 200 with 8192 expected bytes | 0 |
| [Refused address](refused.pcap) | 10.0.2.9 | No TCP connection | 12 |
| [Altered body](altered.pcap) | 10.0.2.2 | HTTP 200 with the final byte changed | 14 |

The three QEMU filter dumps begin with four DHCP frames, three
address conflict probes for 10.0.2.15 with a zero sender address,
gateway ARP and the DNS exchange. The DNS owner is then retired.
TCP resolves its gateway afresh at records 12–13 and connects at
14–16. Record 17 carries the 70-byte GET after the provider omitted
its first transmission. The guest log confirms the retry. The 8252
response bytes span records 19–29. Both peers close through record 32.
Record numbers can vary in a live run, including an initial unsolicited
QEMU router advertisement.

The allowed and altered flows have the same [HTTP transcript](follow.jsonl)
and valid checksums. The `replay` target also extracts each object
and compares every byte to the expected fixture. Only byte 8192
differs, changing from `P` to `X`. The client rejects it despite a
successful transfer. Treat all exported objects as untrusted input.

## Deployment scope

The [staged guest](Makefile) uses a fresh export of one Cathedral
checkout. The kernel, platform and host utilities come from that same
commit. Network goes under `source/distribution/lab/network/Network`.
The stage rebases only the consumer manifests to Cathedral's existing
runtime, frame, broker, shared-page and driver types.

The [platform](https://github.com/CathedralOS/Cathedral/pull/1142)
and [control](https://github.com/CathedralOS/Cathedral/pull/1143)
bindings support tagged pages and bounded VirtIO transmit. The driver
waits for its descriptor to return and never repeats a submission with
uncertain completion. [bundle.env](bundle.env) assigns each task 128
private pages, four shared pages and a clock. Only the provider has
device 3. [link.json](link.json) requests 96 stack pages to hold the
socket table and the broker's storage. The sharing profile has its own
[launch grants](../sharing/bundle.env).

### Which compiler to use

| Workflow | Compiler and library | Reason |
| --- | --- | --- |
| Build and boot the complete guest | Omega `e1b53fc4de40737f5fd1a0b9bbd7af8f96fcf3e2` | This revision understands the kernel's UEFI interrupt bindings. Use it for the kernel, packaging tools, guest, host HTTP peer and inspector. |
| Check the application or package it without booting | Network's CI pin `b74e4359739bf9552b03f121240c735c51a1c224` also works | The newer compiler verifies the user entry and builds the host utilities. Its bundled interrupt module no longer exports `NoDeviceAction`, so this kernel stops in Psi generation at `TrapVector00`. |

Both paths use the same [ELF, manifest and bundle utilities](https://github.com/CathedralOS/Cathedral/pull/1144),
[linker](https://github.com/CathedralOS/Cathedral/pull/1145) and
[user builder](https://github.com/CathedralOS/Cathedral/pull/1146).
The explicit `build-user-root-options` command keeps its component and
link caches separate. The [root Build](build.omg) disables selected
packed vector promotion and automatic vectorization because the kernel
saves FXSAVE state. The build compares the linked ELF's SHA-256 with
its receipt and rejects vector instructions needing extended state.

For earlier captures use the [historical procedure](https://github.com/CathedralOS/Network/blob/9267b6dd1bc05144897f80a12477699d733965a1/examples/cathedral/README.md#build-the-kernel)
at Network `9267b6d`. That checkout includes the old builder patch
and both historical toolchain pins.

## Build the kernel

Use Linux x86-64, Bash, Git, Rustup, Cargo, GNU Make, tar, timeout, sed
and objdump. Set `LLVM_BIN` to an absolute directory containing clang
and ld.lld. Booting also needs iproute2, util-linux with unprivileged
user and network namespaces, dnsmasq, QEMU with TCG, user networking
and filter-dump, and a combined x86-64 OVMF image. Set `QEMU` and
`OVMF` to absolute paths. Keep the same shell between blocks and
start at Network's root.

The linker bounds each receipt to 65536 bytes. Component receipts
list absolute input paths. Use a short path for `LAB`. If the linker
reports `failed to write receipt.json`, keep that output unpublished
and use a fresh short lab under `/tmp`.

```bash
set -eu
export NETWORK="$PWD"
export LAB="$(mktemp -d)"
export QEMU OVMF LLVM_BIN
git clone https://github.com/CathedralOS/Cathedral.git "$LAB/Cathedral"
git -C "$LAB/Cathedral" switch --detach 6fc011b44ab36de69e11712d486684b43dc1a948
git clone https://github.com/CathedralOS/Omega.git "$LAB/Omega"
cd "$LAB/Omega"
git fetch origin e1b53fc4de40737f5fd1a0b9bbd7af8f96fcf3e2
git switch --detach FETCH_HEAD
cargo build --release --locked -j2 -p omega
export OMEGA_BIN="$LAB/Omega/target/release/omega"
export OMEGA_LIBRARY_ROOT="$LAB/Omega/source/library"
export PATH="$(dirname "$OMEGA_BIN"):$PATH"
```

### Package an application without booting

With the shell above, the following command builds and tests the host
utilities, stages the sharing application and writes its ELF, receipt
and `esp/EFI/CATHEDRAL/BUNDLE.BIN` in a new guest work directory. It
requires neither a kernel image nor QEMU. Replace `sharing` with
`cathedral` for the default profile or `streams` for the byte stream API. This step is optional. The live
test builds its own fresh bundle.

```bash
make -C "$NETWORK" -f examples/cathedral/Makefile package GUEST=sharing
```

### Boot a kernel smoke test

Build the peer and inspector with the guest compiler before booting.
The smoke profile checks W^X, timer delivery, system calls and fault
containment in a private network namespace.

```bash
cd "$NETWORK"
timeout 180 omega build --build-dir build/guest-web tests/cathedral_http/build.omg </dev/null
timeout 180 omega build --build-dir build/inspect tools/inspect/build.omg </dev/null
cd "$LAB/Cathedral"
timeout 300 "$OMEGA_BIN" build --target linux_x86_64 --build-dir build/host/harness tools/boot/harness/build.omg </dev/null
harness=build/host/harness/cathedral_harness
timeout 60 "$harness" --self-test </dev/null
timeout 1800 unshare --user --map-root-user --net "$harness" --boot "$PWD" "$OMEGA_BIN" linux_x86_64 smoke 120000 256 "$QEMU" "$OVMF" "$OMEGA_LIBRARY_ROOT" "$LLVM_BIN" </dev/null
```

## Build and boot with isolated peers

Keep the same compiler and library exported. Run the
[guest smoke target](guest.mk) from any directory.

```bash
make -C "$NETWORK" -f examples/cathedral/Makefile smoke
```

The target creates a unique directory under `$LAB` and prints its
path before building. It exports the committed Cathedral tree and
stages the local Network sources, including work in progress. It runs
the format, source-layout and ABI checks, the adapter, socket and service
native/Psi tests and the user packaging tools. It checks the user
ELF disassembly and creates a fresh bundle using the kernel from the
earlier smoke test. Rebuild the kernel if you change Cathedral.

Each guest and its two host peers share a fresh private network namespace.
It has only loopback and no external route. QEMU user networking is
unrestricted **inside** that namespace. The test requires `unshare`
to succeed. Keep the namespace in place. dnsmasq has no upstream or
hosts file. To use a locally extracted binary, export `DNSMASQ` and
`DNS_LIB` with its absolute path and dependency directory. QEMU proxies
one TCP connection through the gateway to [the loopback peer](../../tests/cathedral_http).
The [linked profile](../chromatic/) and [event stream](../events/) select
nginx and their own checks.

Three independent boots require the same results as the captures above.
The target checks the DNS peer's answer, the client and provider reports,
the exact program return and clean bundle exit. The expected and altered
body cases both require the TCP retry and grant release. The inspector
also checks that refused DNS produced no TCP traffic. Find captures,
serial logs and per-peer logs in the printed directory under
`build/network-guest/`. Each run keeps its own archive and build outputs.
They can be discarded after review.

### Drop DNS replies

Run the same default guest with three extra boots. This needs Linux
`iptables` with the statistic match and TShark. The recipe creates a
fresh user and network namespace for each boot. Only there, it installs
an input rule for UDP from 127.0.0.1 port 53 to loopback. The host
namespace and system firewall remain unchanged. The rule disappears
when the last process in the private namespace exits.

```bash
make -C "$NETWORK" -f examples/cathedral/Makefile smoke DNS_LOSS=1
```

| Boot | Dropped DNS replies | Queries | Answer seen by guest | HTTP | Return |
| --- | ---: | ---: | --- | --- | ---: |
| `recover` | 1 | 2 | 10.0.2.2 | All 8192 bytes verified | 0 |
| `denied` | 1 | 2 | 10.0.2.9 | No TCP | 12 |
| `silent` | 3 | 3 | None | No TCP | 13 |

Compare `*-drops.log` from the private firewall with dnsmasq's request
log and the [wire checks](loss.mk). Each dropped reply was sent by the
peer but absent at the guest. The inspector exports the allowed body
and checks the other captures for unexpected TCP. The serial log
records each confirmed retry. Exhaustion requires a report after
checking socket accounting, revocation and retired-handle denial.
See [the provider policy](service/#one-dns-exchange) for timing.

The same directory holds `build.txt` with source revisions, the ELF
size and artifact hashes. Local edits can affect staging. Compare
`staged.sha256` from the build with the actual staged files from the
archive root. Neither file certifies a build's origin.

### Staging a guest separately

For separate packaging work, the lower-level target
`make -f examples/cathedral/Makefile stage APP=/absolute/path` requires
the root of a detached disposable Cathedral worktree with each input
tracked and unmodified, an absent output directory and no symlinks in
the input or output paths. This target writes to that worktree.

## Verification

### One compiler across five profiles

[Network 6d31062](https://github.com/CathedralOS/Network/commit/6d31062e3c55bb859558fcb423fbd935116e3adc)
used Cathedral `cca8bf49a568db15db102940f8e359f5017e2a3a` and the
matching compiler and library at Omega
`e1b53fc4de40737f5fd1a0b9bbd7af8f96fcf3e2`. The linked profile used
[the pinned Chromatic source](../chromatic/). The same kernel passed
UEFI smoke and booted all five profiles. The six host tools ran their
self-tests for each package. Each build passed both gate tables,
source layout and the indicated native/Psi comparisons. Each return
code below was an expected fixture result, including the refusals.

| Profile | ELF bytes | Edges | Comparisons | Boot returns |
| --- | ---: | ---: | ---: | --- |
| Default with DNS loss | 290160 | 1039 | 52 | 0, 12, 14, 0, 12, 13 |
| [Sharing](../sharing/) | 314736 | 1056 | 59 | 0, 24, 24, 0, 12, 18, 19, 20, 23 |
| [Concurrent](../concurrent/) | 290160 | 1041 | 52 | 0, 12, 14, 16, 0 |
| [Events](../events/) | 302448 | 1046 | 55 | 0, 12, 15, 15 |
| [Chromatic](../chromatic/) | 429424 | 1049 | 61 | 0, 12, 14, 15, 13, 15, 15, 13 |

The host used QEMU 10.0.13, LLVM 19, dnsmasq 2.91, nginx 1.26.3 and
TShark 4.4.19 on Linux x86-64. The EFI image SHA-256 was
`19ffe4553c519b48fd018a4a689d5c902486d817aaf7e8d8716a1acaab6e3629`.
For sharing, the linked ELF SHA-256 was
`fa56890e950a96e73ba7605a3716c5f4ed84196305f6a77c201fbe7c329fb8d9`.
The staged manifests, platform trees and artifact hashes were checked
after the runs. These digests identify those runs. Paths can change
artifact bytes. Harness and boundary checks reported unreachable
branches, and the kernel build reported an unused constant.

A second build with Omega `b74e4359739` packaged the sharing profile
with QEMU and OVMF unset. Its 314736-byte ELF matched its receipt.
The newer compiler's bundle was not booted.

### Earlier guest runs

The measurements below cover [Network #205](https://github.com/CathedralOS/Network/pull/205).
See [the four-profile run](../concurrent/README.md#build-and-verification)
for the service with concurrent sockets and the
[five-profile run](../sharing/README.md#build-and-verification) for
independent applications sharing one device.

The clean 65172782 kernel passed the smoke harness with Omega
e1b53fc4de4. W^X, timer wakes, Ring 3 system call and fault containment
were reported. The guest used the resulting EFI image unchanged. The
isolated application passed source layout with 1039 Omega package edges,
the 120-entry ABI check for x86-64 and AArch64, 31 adapter tests, 12
socket tests and three DNS relay tests on native and Psi. The harness and boundary checker
reported unreachable branches. The app build reported the two deliberate
optimizer selections. The platform tree remained unchanged.

With QEMU 10.0.13, LLVM 19, dnsmasq 2.91 and the 277872-byte x86-64
ELF below, the first three boots returned 0, 12 and 14 as expected. TShark verified
every IPv4, UDP and TCP checksum. The inspector extracted both response
bodies byte-for-byte as in the saved fixtures. The refusal had no TCP
traffic. Only this lab profile was tested, using a single emulated vCPU.
The checked-in captures are the original 1cee10a8 fixtures.

### DNS loss run

[Network b8f735da](https://github.com/CathedralOS/Network/commit/b8f735da5b4e035977f681c5b6c007e3ca25ae38)
ran with Cathedral `65172782ec4fe021eda8d824b36bb743a72b5d00`,
Omega `e1b53fc4de40737f5fd1a0b9bbd7af8f96fcf3e2` and the host
utilities from the [earlier build procedure](https://github.com/CathedralOS/Network/blob/9267b6dd1bc05144897f80a12477699d733965a1/examples/cathedral/README.md#build-the-kernel). TShark 4.4.19
recorded the following. Capture timestamps include emulator scheduling.
The retry policy uses the guest clock.

| Boot | Guest query records | Peer replies dropped | Return |
| --- | --- | --- | ---: |
| recover | 10, 11 | 1 packet, 75 bytes | 0 |
| denied | 10, 11 | 1 packet, 75 bytes | 12 |
| silent | 10, 11, 12 | 3 packets, 225 bytes | 13 |

Every retry matched the original 31-byte UDP payload. Record 12 held
the answer in the first two cases. The last guest sent three questions,
reported socket release and exited without TCP. The baseline guest from
[the previous service](https://github.com/CathedralOS/Network/commit/fe71eeca638876e6660cbe8ff6d0a1bb5ba0dbd1)
sent no second question after losing its reply and returned 13
without identifying the cause.

| Artifact in this run | SHA-256 |
| --- | --- |
| `staged.sha256` | `691d3987b8777cb00e89c024c79b76ae4faa59c26103c4e36dd50b566b2e3154` |
| `program.elf` | `a70d659811e70d78fa8e53faf45b6532ad6b240cdbfb52f53f61cbb3e326be0d` |
| `BOOTX64.EFI` | `f4ce09040814a05dce062ded2341e39bbf2218300738a71a44acd6a26bf10ee0` |

For the historical ten-file compatibility patch and its original
1cee10a8 platform pin, see [the previous guest procedure](https://github.com/CathedralOS/Network/tree/3b52803fc47f615aab352f3a56a6037de2a61be7/examples/cathedral).
