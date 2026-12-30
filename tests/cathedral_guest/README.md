# Historical Cathedral UDP guest lab

See [the userspace lab](userspace.md) for the 9594cd9f application
on this kernel and an offline replay of its DHCP, ARP and ICMP traffic.

This optional Linux x86-64 lab crosses a real emulated device boundary.
A disposable Cathedral userspace program gets the device grant, acquires
a DHCP lease, resolves its gateway and verifies an ICMP reply. A small
patch adds one challenge and reply to that program. A separate current
Omega process drives the exchange over loopback. The guest uses its own
historical UDP codec. The [replay test](../replay) checks the captured
wire bytes with Network's current provider and analyzer.

## Revisions and scope

- [Cathedral 72c38c5d](https://github.com/CathedralOS/Cathedral/commit/72c38c5d6e340da3ffbb08fdc55dac3b2a2f2696)
  includes the 1024-entry queue support for legacy VirtIO-net.
- [Omega 51901d1f](https://github.com/CathedralOS/Omega/commit/51901d1fca688d49231d63aeb6822bba05cc6d7d)
  builds this historical kernel and program. Its pinned Rust toolchain
  is nightly-2026-09-04.
- The host peer and replay use Network's regular compiler. Keep the
  compiler and bundled library paths together for each build.

See [boot compatibility](compatibility.md) for checks on Cathedral
6419011d and the incompatible upstream library moves.

This exercise does not qualify current Cathedral for boot. In the
separate Cathedral dff1e743 checkout, Network's f0013bcf compiler rejects
the host harness terminal match. The kernel manifest requests the
retired allocation_bump package and the userspace runtime still imports
the old calling module. The [Cathedral migration notes](https://github.com/CathedralOS/Cathedral/blob/dff1e74348532774f3ef46eb82c5e6182e1a4055/TASKS_RUST.md#current-omega-migration)
also distinguish hosted checks from full boot. Keep this patch and its
artifacts in an isolated historical checkout.

## Build the peer and prepare the baseline

From Network with its usual release Omega compiler and library, GNU
timeout, Git, Cargo and Rustup available, set QEMU, OVMF and LLVM_BIN
to absolute paths. Also install util-linux and iproute2. LLVM_BIN must
contain clang and ld.lld. The lab
uses q35, Haswell TCG, one CPU, 256 MiB and a legacy VirtIO-net adapter
at PCI slot 19. The baseline uses QEMU's restricted user network.

```bash
export QEMU OVMF LLVM_BIN
export NETWORK="$PWD"
timeout 120 omega build --build-dir build/guest-peer tests/cathedral_guest/build.omg </dev/null
export PEER="$NETWORK/build/guest-peer/cathedral_peer"
export LAB="$(mktemp -d)"
git clone https://github.com/CathedralOS/Omega.git "$LAB/Omega"
git clone https://github.com/CathedralOS/Cathedral.git "$LAB/Cathedral"
cd "$LAB/Omega"
git switch --detach 51901d1fca688d49231d63aeb6822bba05cc6d7d
cargo build --release --locked -j2 -p omega
export OMEGA_BIN="$PWD/target/release/omega"
export OMEGA_LIBRARY_ROOT="$PWD/source/library"
export PATH="$(dirname "$OMEGA_BIN"):$PATH"

cd "$LAB/Cathedral"
git switch --detach 72c38c5d6e340da3ffbb08fdc55dac3b2a2f2696
timeout 300 "$OMEGA_BIN" build --target linux_x86_64 --build-dir build/tools/harness tools/boot-harness-rs/harness/build.omg </dev/null
timeout 2400 build/tools/harness/omega-program --boot "$PWD" "$OMEGA_BIN" linux_x86_64 network-test 60000 256 "$QEMU" "$OVMF" "$OMEGA_LIBRARY_ROOT" "$LLVM_BIN" </dev/null
tail -15 build/boot-harness-rs/network-test/serial.log
```

## Challenge in a private namespace

The patch changes the guest acquisition program, adds a bounded transmit
completion check to its userspace VirtIO driver and changes one QEMU
user-network option in the historical harness. The forwarding socket binds only
127.0.0.1:41670. Run this patched harness only with a private network
namespace containing just loopback. The lab disables slirp restriction
inside that namespace to allow the return UDP datagram. No physical
adapter, bridge, TAP or route out of the namespace is required.

```bash
git worktree add --detach "$LAB/echo" HEAD
cd "$LAB/echo"
git apply "$NETWORK/tests/cathedral_guest/historical.patch"
timeout 300 "$OMEGA_BIN" build --target linux_x86_64 --build-dir build/tools/harness tools/boot-harness-rs/harness/build.omg </dev/null
unshare --user --map-root-user --net bash <<'NETNS'
set -eu
ip link set lo up
dir="$PWD/build/boot-harness-rs/network-test"
mkdir -p "$dir"
: >"$dir/serial.log"
timeout 2400 build/tools/harness/omega-program --boot "$PWD" "$OMEGA_BIN" linux_x86_64 network-test 60000 256 "$QEMU" "$OVMF" "$OMEGA_LIBRARY_ROOT" "$LLVM_BIN" </dev/null >../cathedral-network-echo.log 2>&1 &
job=$!
while kill -0 "$job" 2>/dev/null && [ ! -s "$dir/serial.log" ]; do sleep .5; done
while kill -0 "$job" 2>/dev/null && ! grep -aq 'VirtIO-net UDP challenge ready' "$dir/serial.log" 2>/dev/null; do sleep .05; done
peer=1
if grep -aq 'VirtIO-net UDP challenge ready' "$dir/serial.log"; then
    timeout 6 "$PEER" </dev/null && peer=0
fi
guest=0
wait "$job" || guest=$?
tail -12 ../cathedral-network-echo.log | cut -c1-240
tail -18 "$dir/serial.log"
echo host=$peer guest=$guest
test "$peer" = 0 && test "$guest" = 0
NETNS
```

The host uses UDP port 41672. Each request is NET-REQ1 followed by an
eight-byte monotonic tag. The guest accepts exactly one valid message
on 10.0.2.15:41671 from 10.0.2.2:41672 and returns NET-ACK1 followed
by the unchanged tag. The tag correlates this run and provides no
authentication. On success the host exits zero after validating both
the address and bytes. On a missing peer it exits 1 after its three-second
receive timeout. The guest bounds polling and releases the grant.

## Evidence

The baseline boot used Debian QEMU 10.0.13, clang and ld.lld 19.1.7
and the combined OVMF.fd image with SHA-256
`14954040cc754ade0c625ac3470ea46d4c14318b5b1396de4ef77090203d76db`.
It recorded the lease, gateway reply, ICMP match and normal user exit.
Cold builds took substantially longer than the 60-second guest deadline.
The deadline applies after launch. Allow time for the compiler, the
kernel image and all host tools. The historical storage utility produced
unreachable-branch warnings during staging.

A successful challenge must show both the peer match and `host=0 guest=0`.
A guest success alone can be misleading. In an early trial the child
submitted the response descriptor then released the device immediately.
The guest sometimes returned 0 while the host received nothing. The patch
now requires the kernel's TX completed index to match its submitted index
via the userspace device register before the grant is released. The
host still validates the complete reply independently.

[exchange.pcap](exchange.pcap) is an isolated QEMU Ethernet filter dump.
For capture, rerun the same namespace block after staging the guest,
replacing the harness invocation with the following runner invocation.
It uses the staged ESP and adds the packet filter. The runner sets the
working directory and redirects serial output.

```bash
timeout 75 build/tools/qemu-runner/omega-program --protocol "$dir" 60000 0 $'Cathedral network: verified\nCathedral kernel: initial program stopped: Returned(0)' -- "$QEMU" \
    -machine q35 -cpu Haswell -accel tcg -smp 1 -m 256 -device virtio-tablet-pci -bios "$OVMF" \
    -drive format=raw,snapshot=on,file=fat:esp \
    -netdev user,id=lab,restrict=off,ipv6=off,hostfwd=udp:127.0.0.1:41670-10.0.2.15:41671 \
    -monitor none -no-reboot -device virtio-net-pci,netdev=lab,addr=19.0,disable-modern=on,disable-legacy=off,romfile=,mac=52:54:00:12:34:56 \
    -object filter-dump,id=cap,netdev=lab,file=net.pcap -nographic </dev/null >../cathedral-network-echo.log 2>&1 &
```

Inspect it with

```bash
tshark -r "$LAB/echo/build/boot-harness-rs/network-test/net.pcap" -o ip.check_checksum:TRUE -o udp.check_checksum:TRUE \
  -Y 'udp.port == 41671' -T fields -e frame.number -e ip.src -e ip.dst \
  -e udp.srcport -e udp.dstport -e ip.checksum.status -e udp.checksum.status -e udp.payload
```

With the completion check in place, the initial run, five consecutive
uninstrumented repeats and the capture run all returned zero on both
ends. The fixture's records 3–6 show DHCP, 7–8 show ARP, 9–10 show
ICMP echo and 11–12 carry the challenge and reply. Firmware multicast
traffic before DHCP can change the record numbers on a new boot.
TShark reported valid IPv4 and UDP checksums for both challenge
directions. From Network with its regular compiler and sibling Cathedral
checkout, run `make check-tests/replay` to verify packet interpretation,
Ethernet padding exclusion, payload correlation, exact guest reply
re-encoding and rejection of a damaged reply.

For the current offline inspector, from the repository root

```bash
timeout 120 omega build --build-dir build/guest-inspector tools/inspect/build.omg </dev/null
timeout 10 build/guest-inspector/inspect tests/cathedral_guest/exchange.pcap \
    --tsv udp.src_port,udp.dst_port,udp.length,udp.checksum_status \
    --where 'udp.src_port=41672 || udp.src_port=41671' </dev/null
```

It reports records 11 and 12, each with UDP length 24 and checksum
status 2 (valid). Each 24-byte datagram contains an eight-byte UDP header
and a 16-byte message.
