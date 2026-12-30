# Cathedral userspace on the historical UEFI kernel

This Linux x86-64 exercise runs the **9594cd9f network application**
on the **72c38c5d kernel**. The newer compiler, application, driver,
broker and bundle tools live in a disposable worktree. The older kernel
provides the gate ABI and real VirtIO device access. Neither the kernel
source nor its EFI image is modified.

The test covers Cathedral's own network implementation. It stops after
DHCPv4, ARP and ICMP. Continue with [Network DNS and HTTP](../cathedral_stack/)
to exercise guest broker flows and TCP recovery. See [boot compatibility](compatibility.md) for the
separate handoff problem preventing a full 9594cd9f kernel boot.

## Offline replay

Use the normal Network compiler and library from the repository root
to inspect [the eight captured frames](userspace.pcap).

```bash
timeout 180 omega build --build-dir build/arrival-inspector tools/inspect/build.omg </dev/null
timeout 10 build/arrival-inspector/inspect tests/cathedral_guest/userspace.pcap \
    --tsv dhcp.message_type,dhcp.xid,arp.operation,icmp.type,icmp.sequence,icmp.checksum_status </dev/null
```

| Records | Expected result |
| --- | --- |
| 1–4 | DHCP Discover, Offer, Request and ACK (1, 2, 3, 5) with transaction ID 1130460259 |
| 5–6 | ARP request and reply (1, 2) for the gateway 10.0.2.2 |
| 7–8 | ICMP echo request and reply (8, 0), sequence 19 and checksum status 2 on both |

## Build the newer userspace

First complete [the historical baseline](README.md#build-the-peer-and-prepare-the-baseline),
stopping before the challenge patch. Keep its absolute `LAB`, `NETWORK`,
`LLVM_BIN`, `QEMU` and `OVMF` paths. The following Bash commands use
Git, Rustup, Cargo, GNU sed and util-linux. They create two detached
worktrees alongside that baseline. Use Omega f4935e5f in release mode
with its matching bundled library.

```bash
set -eu
git -C "$LAB/Omega" worktree add --detach "$LAB/Omega-user" f4935e5f8379a25ac85a0ce4865bb6d97e7358b9
git -C "$LAB/Cathedral" worktree add --detach "$LAB/Cathedral-user" 9594cd9f30395574b0c4a4ab8cbbe67e22373b6e
(cd "$LAB/Omega-user" && cargo build --release --locked -j2 -p omega)
export OMEGA_BIN="$LAB/Omega-user/target/release/omega"
export OMEGA_LIBRARY_ROOT="$LAB/Omega-user/source/library"
export PATH="$(dirname "$OMEGA_BIN"):$PATH"
cd "$LAB/Cathedral-user"
mapfile -t paths <"$NETWORK/tests/cathedral_guest/userspace.list"
test "${#paths[@]}" = 37
sed -i -E 's/\<bool\>/bool8/g' "${paths[@]}"
runtime=source/platform/libraries/user-runtime
sed -i 's|{std}/calling.omg|{std}/calling/calling.omg|' \
    "$runtime"/{kernel,arch/x86_64/calling,arch/aarch64/calling,arch/aarch64/kernel}.omg
sed -i 's/::FixedLayout</::Layout</g' "$runtime/kernel.omg"
sed -i -E 's/Gate(Low|High|Extra)Fields::KernelIssued/Gate\1::KernelIssued/g' \
    "$runtime"/{kernel,arch/aarch64/kernel}.omg
git diff --check
git diff --name-only | cmp - "$NETWORK/tests/cathedral_guest/userspace.list"
```

The compatibility edits are limited to the [37 listed files](userspace.list)
needed for this program. Old `bool` storage becomes byte-sized `bool8`.
Four imports follow the moved calling module. Four layout providers
implement the renamed Layout trait. Each closed KernelIssued domain
uses its actual GateLow, GateHigh or GateExtra storage type as carrier
in declarations and signatures. These edits preserve the issuance
policy, field order, offsets, selectors and calling plans. Keep the
experiment local to this revision. General ABI compatibility across
other programs has not been established.

Build the host tools, check the 120-entry gate tables and create the
startup ELF. The network lab supplies `link.json` and uses the
`build-user` path for boot programs. `build-cxe` requires a separate
`process.json` manifest.

```bash
set -eu
timeout 300 "$OMEGA_BIN" build --target linux_x86_64 --build-dir build/host/harness tools/boot/harness/build.omg </dev/null
h=build/host/harness/omega-program
timeout 30 "$h" --self-test
for name in omega-component-elf omega-component-packager omega-user-builder omega-user-manifest omega-user-linker bundle-v2; do
    timeout 180 "$h" --build-tool "$PWD" "$OMEGA_BIN" linux_x86_64 "$name" "$OMEGA_LIBRARY_ROOT" </dev/null
done
timeout 240 "$h" --check-boundary "$PWD" "$OMEGA_BIN" linux_x86_64 "$OMEGA_LIBRARY_ROOT" </dev/null
tools="$PWD/build/host"
timeout 300 "$tools/omega-user-builder/omega-program" build-user "$PWD" "$OMEGA_BIN" linux_x86_64 \
    "$PWD/source/distribution/lab/network/native" "$LLVM_BIN/clang" "$LLVM_BIN/ld.lld" \
    "$tools/omega-component-packager/omega-program" "$tools/omega-component-elf/omega-program" \
    "$tools/omega-user-manifest/omega-program" "$tools/omega-user-linker/omega-program" "$OMEGA_LIBRARY_ROOT" </dev/null
```

## Pair the artifacts and capture

Use the historical two-task bundle settings with the new ELF in both
slots. The newer [network profile](https://github.com/CathedralOS/Cathedral/blob/9594cd9f30395574b0c4a4ab8cbbe67e22373b6e/tools/boot/profiles/network.json)
also grants the supervisor a clock. Only its child gets device 3.
The guest network uses restricted QEMU user mode inside a private
namespace. No external peer or host forwarding is necessary.

```bash
set -eu
base="$LAB/Cathedral/build/boot-harness-rs/network-test"
dir="$PWD/build/compat-guest"
img="$PWD/build/omega-user/distribution/lab/network/native/program.elf"
mkdir -p "$dir/esp/EFI/BOOT" "$dir/esp/EFI/CATHEDRAL"
cp "$base/esp/EFI/BOOT/BOOTX64.EFI" "$dir/esp/EFI/BOOT/BOOTX64.EFI"
{
    sed -E '/^CATHEDRAL_(INIT|LAUNCH_0)_ELF=/d;s/^CATHEDRAL_INIT_CLOCK=0$/CATHEDRAL_INIT_CLOCK=1/' "$base/bundle.env"
    printf 'CATHEDRAL_INIT_ELF=%s\nCATHEDRAL_LAUNCH_0_ELF=%s\n' "$img" "$img"
} >"$dir/bundle.env"
build/host/bundle-v2/omega-program --self-test
build/host/bundle-v2/omega-program "$dir/bundle.env" "$dir/esp/EFI/CATHEDRAL/BUNDLE.BIN"
cd "$dir"
: >serial.log
timeout 110 unshare --user --map-root-user --net "$QEMU" \
    -machine q35 -cpu Haswell -accel tcg -smp 1 -m 256 -bios "$OVMF" \
    -drive format=raw,snapshot=on,file=fat:esp \
    -netdev user,id=lab,restrict=on,ipv6=off \
    -device virtio-net-pci,netdev=lab,addr=19.0,disable-modern=on,disable-legacy=off,romfile=,mac=52:54:00:12:34:56 \
    -object filter-dump,id=capture,netdev=lab,file=guest.pcap \
    -monitor none -display none -serial file:serial.log -no-reboot </dev/null >qemu.log 2>&1 &
job=$!
while kill -0 "$job" 2>/dev/null && ! grep -aq 'Cathedral kernel: user bundle exited' serial.log; do sleep .25; done
kill "$job" 2>/dev/null || true
wait "$job" || true
tail -17 serial.log
grep -aq 'Cathedral network: verified' serial.log
grep -aq 'Cathedral kernel: initial program stopped: Returned(0)' serial.log
grep -aq 'Cathedral kernel: user bundle exited ok' serial.log
```

Two fresh boots with QEMU 10.0.13 and LLVM 19 produced the DHCP lease,
gateway reply and ICMP match, then all three serial markers. The program
ELF was 64880 bytes. The host tools emitted unreachable-branch warnings
in the image bundle and boundary check. Both checks passed. Replay
`$dir/guest.pcap` from the Network root with the normal Network compiler
and inspector. Match the DHCP, ARP and ICMP exchanges by protocol. A later run
contained a leading ICMPv6 Multicast Listener Report and echo sequence
18 instead of 19. The request and reply must agree. Timestamps vary.
