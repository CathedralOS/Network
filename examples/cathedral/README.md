# A routed network client in Cathedral

The program runs as two userspace tasks on x86-64. The supervisor has
no network device. It sends one DNS request and one HTTP request over
two scoped Cathedral broker flows. Only the provider has the VirtIO-net
grant. Network supplies DHCP, address probing, routes, ARP, IPv4, UDP,
DNS, TCP retransmission and HTTP framing. The sample uses the packages
from **this checkout** without changing their implementations.

| Start here | Responsibility |
| --- | --- |
| [main.omg](main.omg) | Enter the correct role, open kernel control channels, cancel or wait, release the device |
| [client.omg](client.omg) | Build the DNS transaction, correlate the reply, enforce the destination and validate the HTTP result |
| [broker.omg](broker.omg) | Issue scoped Reach and Serve grants, enforce the operation, forward both messages, revoke and test the old handle |
| [interface.omg](interface.omg) | Pin a DHCP authority and reservation, drive the lease through three ARP probes, gate operations by lease generation |
| [runtime.omg](runtime.omg) | Read the 100 Hz guest clock and emit serial messages |
| [pump.omg](pump.omg) | Open and drive one authorized UDP or TCP socket over the driver, then reconcile byte counters and revoke the owner |
| [Socket service](../../stack/sockets/) | Reusable queue limits, timers, readiness and teardown shared with Linux peer tests |

Only the exact A query for `omega.invalid` and `GET /stream` are
admitted. The returned address must be the allowed gateway, 10.0.2.2.
The provider checks this independently before opening TCP. The endpoint
writes the request once. The provider deliberately omits the first
resulting data frame before VirtIO submission and requires a TCP retry.
Only the retransmission is visible in the capture.

Each exchange permits one socket for the authenticated owner, a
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
scheduling across clients.

## Check and replay without QEMU

With Network's regular Omega compiler and a sibling Cathedral checkout,
run `make source-check` for compilation and `make integration` for
the guest captures. The [sample check](Makefile) exports just the
required Cathedral packages at the sibling's HEAD to a temporary directory,
creates a detached snapshot there and runs `--check --verify` on the staged
app. It does not change the source checkout. CI checks Cathedral revision
`a7e77ec6d5c292aa235f546633242f8a88cc4f41` this way.

```bash
make -f examples/cathedral/Makefile check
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

Keep this opt-in lab separate from your main Cathedral checkout. The
kernel is built in one detached worktree, the guest in a second and
host-only packaging utilities in a third. The following prerequisites
remain specific to the pinned upstream versions.

- Cathedral's user runtime still has the older boolean, calling-module,
  layout and Gate carrier spellings. The [staging target](Makefile) only
  touches ten files used by this app. [runtime.patch](runtime.patch)
  updates control flow in eight of them. It preserves the checked gate
  ABI and keeps the large byte loops in terminal position. It also adds
  a bounded VirtIO transmit operation. The driver waits for its single
  descriptor to return before the next send or device release. It never
  retries a submission with uncertain completion.
- Current kernel and component-packager tools use the newer compiler.
  The ELF extractor, user builder, manifest, linker and bundle tool
  still require older source syntax. Build those host utilities from
  Cathedral 9594cd9f with their matching compiler. The new compiler
  dropped the command-line optimization switch. [builder.patch](builder.patch)
  removes that switch from the disposable user builder. The new app's
  [root Build](build.omg) disables packed vector promotion and automatic
  vectorization directly. The kernel saves legacy FXSAVE state. Check
  the resulting user ELF for vector instructions needing extended state.
- The component packager inventories paths beneath Cathedral's source
  root. Stage the Network modules under `distribution/lab/network` and
  rebase the two manifests' paths to Cathedral's existing libraries.
  Do not mix different Frame declarations. The app depends on the
  platform's real frame, broker, shared-page and driver types.
- [bundle.env](bundle.env) gives each task 128 private pages, four shared
  pages and a clock. Only the provider has device 3. The procedure
  replaces no system launch profile and changes no kernel source.
  [link.json](link.json) requests 96 stack pages to hold the bounded
  socket table and the broker's own storage.

## Build the kernel

Use Linux x86-64, Bash, Git, Rustup and Cargo, GNU Make, tar, timeout, sed,
objdump, iproute2, util-linux with unprivileged user and network
namespaces, dnsmasq and QEMU with TCG, user networking and filter-dump.
Use a combined x86-64 OVMF image. Set `QEMU`, `OVMF` and `LLVM_BIN` to
absolute paths. The LLVM directory must contain clang and ld.lld.
Start at Network's root with its regular compiler and library.
Keep the same shell between the following blocks.

```bash
set -eu
export NETWORK="$PWD"
export LAB="$(mktemp -d)"
export QEMU OVMF LLVM_BIN
timeout 180 omega build --build-dir build/guest-web tests/cathedral_http/build.omg </dev/null
timeout 180 omega build --build-dir build/inspect tools/inspect/build.omg </dev/null
git clone https://github.com/CathedralOS/Cathedral.git "$LAB/Cathedral"
git clone https://github.com/CathedralOS/Omega.git "$LAB/Omega"
cd "$LAB/Cathedral"
git switch --detach 1cee10a8ebebb45d0611f5df6f71f821fe1924bf
git worktree add --detach "$LAB/Cathedral-app" HEAD
git worktree add --detach "$LAB/Cathedral-tools" 9594cd9f30395574b0c4a4ab8cbbe67e22373b6e
cd "$LAB/Omega"
git fetch origin e1b53fc4de40737f5fd1a0b9bbd7af8f96fcf3e2
git switch --detach FETCH_HEAD
git worktree add --detach "$LAB/Omega-tools" f4935e5f8379a25ac85a0ce4865bb6d97e7358b9
cargo build --release --locked -j2 -p omega
export OMEGA_BIN="$LAB/Omega/target/release/omega"
export OMEGA_LIBRARY_ROOT="$LAB/Omega/source/library"
export PATH="$(dirname "$OMEGA_BIN"):$PATH"
cd "$LAB/Cathedral"
timeout 300 "$OMEGA_BIN" build --target linux_x86_64 --build-dir build/host/harness tools/boot/harness/build.omg </dev/null
h=build/host/harness/cathedral_harness
timeout 60 "$h" --self-test </dev/null
timeout 1800 "$h" --boot "$PWD" "$OMEGA_BIN" linux_x86_64 smoke 120000 256 "$QEMU" "$OVMF" "$OMEGA_LIBRARY_ROOT" "$LLVM_BIN" </dev/null
```

## Build the five host utilities

This subshell keeps the older compiler and library together.

```bash
(
set -eu
cd "$LAB/Omega-tools"
cargo build --release --locked -j2 -p omega
export OMEGA_BIN="$LAB/Omega-tools/target/release/omega"
export OMEGA_LIBRARY_ROOT="$LAB/Omega-tools/source/library"
export PATH="$(dirname "$OMEGA_BIN"):$PATH"
cd "$LAB/Cathedral-tools"
git apply "$NETWORK/examples/cathedral/builder.patch"
for name in component/elf user/builder user/manifest user/linker; do
    timeout 180 "$OMEGA_BIN" build --target linux_x86_64 --build-dir "build/prior/$name" "tools/packaging/$name/build.omg" </dev/null
done
timeout 180 "$OMEGA_BIN" build --target linux_x86_64 --build-dir build/prior/bundle tools/boot/image/bundle/build.omg </dev/null
)
```

## Build the guest

Apply the compatibility changes once to the fresh app worktree. Check
source layout, gate tables and the entire resulting ELF. To test another
revision, stage it in a fresh detached worktree. Keep the source under
`$LAB` disposable. Staging requires the root of a detached worktree, a
tracked and unmodified copy of every patched file, and an absent output
directory. Symlinks in the input and output paths are refused.

```bash
set -eu
make -C "$NETWORK" -f examples/cathedral/Makefile stage APP="$LAB/Cathedral-app"
cd "$LAB/Cathedral-app"
timeout 300 "$OMEGA_BIN" build --target linux_x86_64 --build-dir build/host/harness tools/boot/harness/build.omg </dev/null
h=build/host/harness/cathedral_harness
timeout 180 "$h" --format "$PWD" "$OMEGA_BIN" HEAD
timeout 180 "$h" --format-check "$PWD" "$OMEGA_BIN" HEAD
for cmd in source-layout check-boundary; do
    timeout 300 "$h" "--$cmd" "$PWD" "$OMEGA_BIN" linux_x86_64 "$OMEGA_LIBRARY_ROOT" </dev/null
done
timeout 240 "$OMEGA_BIN" build --compare-tests --build-dir build/adapter-test source/distribution/lab/network/Network/integrations/cathedral/build.omg </dev/null
timeout 240 "$OMEGA_BIN" build --compare-tests --build-dir build/sockets-test source/distribution/lab/network/Network/stack/sockets/build.omg </dev/null
timeout 180 "$h" --build-tool "$PWD" "$OMEGA_BIN" linux_x86_64 omega-component-packager "$OMEGA_LIBRARY_ROOT" </dev/null
tools="$LAB/Cathedral-tools/build/prior"
timeout 300 "$tools/user/builder/omega-program" build-user "$PWD" "$OMEGA_BIN" linux_x86_64 \
    "$PWD/source/distribution/lab/network/Network/examples/cathedral" "$LLVM_BIN/clang" "$LLVM_BIN/ld.lld" \
    "$PWD/build/host/omega-component-packager/cathedral_omega_component_packager" "$tools/component/elf/omega-program" \
    "$tools/user/manifest/omega-program" "$tools/user/linker/omega-program" "$OMEGA_LIBRARY_ROOT" </dev/null
f=build/omega-user/distribution/lab/network/Network/examples/cathedral/program.elf
test -s "$f"
objdump -d "$f" >build/network-guest.asm
if grep -E '[[:space:]]v[a-z]+[[:space:]]' build/network-guest.asm; then exit 1; fi
```

## Boot with isolated peers

Each guest and its two host peers share a fresh private network namespace.
It has only loopback and no external route. Keep unrestricted QEMU user
networking inside that namespace. dnsmasq has no upstream or hosts file.
To use a locally extracted binary, export `DNSMASQ` and `DNS_LIB` with
its path and dependency directory. QEMU proxies one TCP connection
through the gateway to [the loopback peer](../../tests/cathedral_http).

Three independent boots exercise success, a different DNS address and
a changed final body byte. Each boot uses fresh peers. The positive
and changed-body cases require the TCP retry and successful release
of the socket account and broker grants.

```bash
set -eu
cd "$LAB/Cathedral-app"
dir="$PWD/build/network-guest"
img="$PWD/build/omega-user/distribution/lab/network/Network/examples/cathedral/program.elf"
mkdir -p "$dir/esp/EFI/BOOT" "$dir/esp/EFI/CATHEDRAL"
cp "$LAB/Cathedral/build/boot-harness-rs/omega-kernel/out/cathedral.exe" "$dir/esp/EFI/BOOT/BOOTX64.EFI"
{
    cat "$NETWORK/examples/cathedral/bundle.env"
    printf 'CATHEDRAL_INIT_ELF=%s\nCATHEDRAL_LAUNCH_0_ELF=%s\n' "$img" "$img"
} >"$dir/bundle.env"
bundle="$LAB/Cathedral-tools/build/prior/bundle/omega-program"
timeout 10 "$bundle" --self-test
timeout 30 "$bundle" "$dir/bundle.env" "$dir/esp/EFI/CATHEDRAL/BUNDLE.BIN"
export PEER="$NETWORK/build/guest-web/cathedral_http"
export DNSMASQ="${DNSMASQ:-dnsmasq}" QEMU OVMF
cd "$dir"
for mode in allowed refused altered; do
answer=10.0.2.2
if test "$mode" = refused; then answer=10.0.2.9; fi
ANSWER="$answer" MODE="$mode" unshare --user --map-root-user --net bash <<'NETNS'
set -eu
export LC_ALL=C
ip link set lo up
LD_LIBRARY_PATH="${DNS_LIB:-${LD_LIBRARY_PATH:-}}" "$DNSMASQ" \
    --no-daemon --conf-file=/dev/null --no-resolv --no-hosts --log-queries \
    --log-facility=- --pid-file= --bind-interfaces --listen-address=127.0.0.1 \
    --port=53 --address=/omega.invalid/"$ANSWER" --local-ttl=60 >dns.log 2>&1 &
dns=$!
peer=("$PEER")
if test "$MODE" = altered; then peer+=(--alter); fi
"${peer[@]}" >http.log 2>&1 &
web=$!
trap 'kill "$dns" "$web" 2>/dev/null || true' EXIT
for _ in {1..50}; do
    if grep -q 'HTTP peer ready' http.log && grep -q 'started' dns.log; then break; fi
    sleep .1
done
kill -0 "$dns" "$web" || { cat dns.log http.log; exit 1; }
grep -q 'HTTP peer ready' http.log
grep -q 'started' dns.log
: >serial.log
timeout 110 "$QEMU" \
    -machine q35 -cpu Haswell -accel tcg -smp 1 -m 256 -bios "$OVMF" \
    -drive format=raw,snapshot=on,file=fat:esp \
    -netdev user,id=lab,restrict=off,ipv6=off \
    -device virtio-net-pci,netdev=lab,addr=19.0,disable-modern=on,disable-legacy=off,romfile=,mac=52:54:00:12:34:56 \
    -object filter-dump,id=capture,netdev=lab,file=guest.pcap \
    -monitor none -display none -serial file:serial.log -no-reboot </dev/null >qemu.log 2>&1 &
job=$!
while kill -0 "$job" 2>/dev/null && ! grep -aq 'Cathedral kernel: user bundle exited' serial.log; do sleep .25; done
kill "$job" 2>/dev/null || true
wait "$job" || true
tail -17 serial.log
grep -Fq 'query[A] omega.invalid' dns.log
grep -Fq "omega.invalid is $ANSWER" dns.log
grep -aq 'Cathedral kernel: user bundle exited ok' serial.log
if test "$ANSWER" = 10.0.2.2; then
    grep -aq 'Network DHCP lease and ARP probes verified' serial.log
    grep -aq 'Network DNS A answer matched' serial.log
    grep -aq 'Network TCP recovered omitted GET' serial.log
    grep -aq 'Network socket accounts and broker grants released' serial.log
    if test "$MODE" = altered; then
        grep -q 'Sent 8192 bytes with changed last byte' http.log
        grep -aq 'Network HTTP content refused' serial.log
        grep -aq 'Cathedral kernel: initial program stopped: Returned(14)' serial.log
        if grep -aq 'Cathedral network: verified' serial.log; then exit 1; fi
    else
        grep -q 'Received GET /stream and sent 8192 bytes' http.log
        grep -aq 'Network HTTP 8192-byte response verified' serial.log
        grep -aq 'Cathedral kernel: initial program stopped: Returned(0)' serial.log
    fi
    wait "$web"
    trap 'kill "$dns" 2>/dev/null || true' EXIT
else
    grep -aq 'Network DNS destination refused' serial.log
    grep -aq 'Cathedral kernel: initial program stopped: Returned(12)' serial.log
    if grep -aq 'Cathedral network: verified' serial.log; then exit 1; fi
    kill -0 "$web"
fi
mv guest.pcap "$MODE.pcap"
cp serial.log "$MODE.log"
NETNS
done
timeout 10 "$NETWORK/build/inspect/inspect" refused.pcap --where tcp </dev/null >denied.jsonl
test ! -s denied.jsonl
```

## Verification

The clean 1cee10a8 kernel passed the smoke harness with Omega
e1b53fc4de4. W^X, timer wakes, Ring 3 system call and fault containment
were reported. Its EFI image was copied unchanged. The isolated app
worktree passed the source-layout check with 1037 Omega package edges,
the 120-entry ABI check for x86-64 and AArch64, and all 31 adapter and
11 socket tests on native and Psi. The harness and boundary checker
reported unreachable branches. The app build reported the two deliberate
optimizer selections.

With QEMU 10.0.13, LLVM 19, dnsmasq 2.91 and a 261488-byte x86-64
ELF, two complete sets of boots returned 0, 12 and 14 as expected.
Each TCP run completed the retry, acknowledged the transferred pages, released
the socket and broker grants and waited for the provider. TShark verified
every IPv4, UDP and TCP checksum in the saved captures. The DNS refusal
released the channel without sending TCP. QEMU used software emulation
and a single vCPU. This is a lab application with an explicit compatible
build path. The stock desktop and other profiles were outside this test.
