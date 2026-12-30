# DNS and HTTP across a Cathedral guest broker

See [the routed guest client](../../examples/cathedral/) to run the current
Network packages with the 3f243d88 kernel and staged userspace. This older
exercise preserves an independent baseline for the previous compiler.

This optional Linux x86-64 lab runs Network code in a real emulated
Cathedral userspace process pair. The guest resolves `omega.invalid`,
requests `GET /guest`, recovers a deliberately omitted TCP segment
and verifies a complete HTTP response. A second boot changes just the
DNS answer. The guest refuses that destination before opening TCP.

Use [the older UEFI kernel with the 9594cd9f userspace](../cathedral_guest/userspace.md).
This exercise leaves the kernel, compiler and language unchanged. See
[the compatibility notes](../cathedral_guest/compatibility.md) for why
the newer kernel is a separate task.

## Replay without booting

Run `make integration` from the Network root with its regular compiler.
It checks the two DNS answers and the [HTTP transcript](follow.jsonl)
and requires zero TCP records in the refusal capture. For details use

```bash
cd tests/cathedral_stack
for f in allowed.pcap refused.pcap; do
    ../../build/inspect/inspect "$f" --tsv dns.id,dns.answer.a,dns.answer.ttl,udp.checksum_status \
        --where 'dns.qname=omega.invalid'
    tshark -r "$f" -d tcp.port==18181,http -o ip.check_checksum:true \
        -o udp.check_checksum:true -o tcp.check_checksum:true -T fields \
        -e frame.number -e frame.time_relative -e ip.checksum.status \
        -e udp.checksum.status -e tcp.checksum.status -e _ws.col.Info
done
../../build/inspect/inspect allowed.pcap --follow 11 --http
cd ../..
```

| Capture | Records | Evidence |
| --- | --- | --- |
| [Allowed](allowed.pcap) | 1–8 | DHCPv4, gateway ARP and ICMP echo |
| Allowed | 9–10 | A query from 41674 to 53, ID 11, answer 10.0.2.2 with TTL 60 |
| Allowed | 11–13 | TCP handshake from 41673 to 18181 |
| Allowed | 14–16 | One 69-byte GET about one second after the handshake, ACK and 65-byte response |
| Allowed | 17–20 | Peer FIN, guest ACK, guest FIN and final ACK |
| [Refused](refused.pcap) | 1–11 | Additional multicast listener report, same startup and DNS query, answer 10.0.2.9 with TTL 60, no TCP |

TShark validated every IPv4, UDP and TCP checksum. The guest omits
the first GET **before** submitting it to VirtIO. Only its retry appears
in the capture. The guest requires the endpoint's retry flag, original
sequence number and exact bytes before logging recovery. A packet trace
alone cannot establish that the earlier segment existed. Live record
numbers, sequence values, ticks and the multicast report can vary.

## Where the code runs

The small entry changes and four new modules in [guest.patch](guest.patch)
apply to the network lab under `source/distribution/lab/network/native`.

- `guest_client.omg` runs in the supervisor with no device. Network's
  [DNS client](../../clients/dns) correlates the peer, ID, question,
  type and deadline. The supervisor requires one direct A result with a
  positive TTL and the allowed address. It sends that address and the
  GET through a second tagged page, then uses [HTTP](../../protocols/http)
  to validate framing and compares the entire response including NET-HTTP.
- `guest_provider.omg` runs in the child with the sole device grant.
  It uses Cathedral's existing broker, grants and shared pages. The
  bootstrap links identify the tasks. Each exchange gets a separate
  delegated Reach and matching Serve grant, one flow, a 1200-byte queue
  and a 2400-byte rate budget. Both directions pass through the broker.
  It revokes Reach, checks that the old handle cannot send and disconnects
  the principals before returning the page. An IPC tag conveys no authority.
- `guest_wire.omg` admits the exact query and checks the learned
  Ethernet pair, IPv4 addresses, header, length, fragment flags,
  UDP ports and checksums before forwarding one response.
- `guest_tcp.omg` accepts only the exact GET and gateway. Network's
  [windowed endpoint](../../stack/endpoints/tcp_window) provides the active
  connection, timers, retransmission and orderly close. The adapter
  converts this kernel's 100 Hz ticks to milliseconds. Its response
  buffer rejects 1200 bytes or more. It returns data after both FINs.

This is a bounded fixture. The guest uses Cathedral's DHCP, ARP, echo,
Ethernet and VirtIO implementation. It has a single known gateway,
fixed ports, fixed IPv4 headers, one DNS exchange and one HTTP exchange.
IDs and the initial TCP sequence are clock-derived. The lab provides no
DNS authentication or HTTP confidentiality. QEMU user networking
proxies the TCP connection to a synthetic loopback peer.

## Rebuild the guest

From the Network root with the normal Omega toolchain, prepare the
host [HTTP peer](../cathedral_http) and inspector. Install dnsmasq in
addition to the prerequisites for the userspace lab.

```bash
timeout 180 omega build --build-dir build/guest-web tests/cathedral_http/build.omg </dev/null
timeout 180 omega build --build-dir build/inspect tools/inspect/build.omg </dev/null
```

Follow [the userspace build](../cathedral_guest/userspace.md#build-the-newer-userspace)
including the historical baseline, stopping before pairing the artifacts.
Keep the environment, compiled host tools and both detached Cathedral
worktrees. The commands below need Bash and the full Network history.
They add a detached Network revision and stage the eight packages under
the guest's source root for Cathedral's component input manifest.

[network.patch](network.patch) is local to this detached copy. Omega
f4935e5f needs explicit overflow guards for addition in wire reads and
writes, a bounded TCP output slice, and a narrowed, saturating TTL
subtraction under an existing age check. No Network release source
is overwritten. All 78 native/Psi comparisons across the eight packages
passed with these adjustments.

```bash
set -eu
patches="$NETWORK/tests/cathedral_stack"
git -C "$NETWORK" worktree add --detach "$LAB/Network-user" 7de30b8a634c483fdef90af40edb8522fb95238e
git -C "$LAB/Network-user" apply "$patches/network.patch"
cd "$LAB/Cathedral-user"
git diff --name-only | cmp - "$NETWORK/tests/cathedral_guest/userspace.list"
git apply "$patches/guest.patch"
for dir in core/internet protocols/{ipv4,udp,dns,http,tcp} clients/dns stack/endpoints/tcp_window; do
    (cd "$LAB/Network-user" && timeout 180 "$OMEGA_BIN" build --compare-tests \
        --build-dir "build/$dir" "$dir/build.omg" </dev/null)
    mkdir -p "source/stack/$dir"
    cp "$LAB/Network-user/$dir/"*.omg "source/stack/$dir/"
done
tools="$PWD/build/host"
timeout 300 "$tools/omega-user-builder/omega-program" build-user "$PWD" "$OMEGA_BIN" linux_x86_64 \
    "$PWD/source/distribution/lab/network/native" "$LLVM_BIN/clang" "$LLVM_BIN/ld.lld" \
    "$tools/omega-component-packager/omega-program" "$tools/omega-component-elf/omega-program" \
    "$tools/omega-user-manifest/omega-program" "$tools/omega-user-linker/omega-program" "$OMEGA_LIBRARY_ROOT" </dev/null
```

## Boot the two cases

Grant four shared pages to each role in the test bundle. Only the
device child has access to VirtIO. Each boot runs in a fresh network
namespace containing only loopback. Keep QEMU's unrestricted user
network **inside this namespace**. The gateway maps to loopback there.
There is no external route, host forwarding or upstream DNS. If using
a locally extracted dnsmasq, set `DNSMASQ` to its executable and
`DNS_LIB` to its dependency directory.

```bash
set -eu
cd "$LAB/Cathedral-user"

base="$LAB/Cathedral/build/boot-harness-rs/network-test"
dir="$PWD/build/guest-stack"
img="$PWD/build/omega-user/distribution/lab/network/native/program.elf"
mkdir -p "$dir/esp/EFI/BOOT" "$dir/esp/EFI/CATHEDRAL"
cp "$base/esp/EFI/BOOT/BOOTX64.EFI" "$dir/esp/EFI/BOOT/BOOTX64.EFI"
{
    sed -E '/^CATHEDRAL_(INIT|LAUNCH_0)_ELF=/d;s/^CATHEDRAL_INIT_CLOCK=0$/CATHEDRAL_INIT_CLOCK=1/;s/_SHARED_PAGES=0$/_SHARED_PAGES=4/' "$base/bundle.env"
    printf 'CATHEDRAL_INIT_ELF=%s\nCATHEDRAL_LAUNCH_0_ELF=%s\n' "$img" "$img"
} >"$dir/bundle.env"
build/host/bundle-v2/omega-program --self-test
build/host/bundle-v2/omega-program "$dir/bundle.env" "$dir/esp/EFI/CATHEDRAL/BUNDLE.BIN"
export PEER="$NETWORK/build/guest-web/cathedral_http"
export DNSMASQ="${DNSMASQ:-dnsmasq}" QEMU OVMF
cd "$dir"
for answer in 10.0.2.2 10.0.2.9; do
ANSWER="$answer" unshare --user --map-root-user --net bash <<'NETNS'
set -eu
export LC_ALL=C
ip link set lo up
LD_LIBRARY_PATH="${DNS_LIB:-${LD_LIBRARY_PATH:-}}" "$DNSMASQ" \
    --no-daemon --conf-file=/dev/null --no-resolv --no-hosts --log-queries \
    --log-facility=- --pid-file= --bind-interfaces --listen-address=127.0.0.1 \
    --port=53 --address=/omega.invalid/"$ANSWER" --local-ttl=60 >dns.log 2>&1 &
dns=$!
"$PEER" >http.log 2>&1 &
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
    grep -aq 'Network DNS A answer matched' serial.log
    grep -aq 'Network TCP recovered omitted GET' serial.log
    grep -aq 'Network HTTP response verified' serial.log
    grep -aq 'Cathedral kernel: initial program stopped: Returned(0)' serial.log
    grep -q 'Received GET /guest and sent NET-HTTP' http.log
    wait "$web"
    trap 'kill "$dns" 2>/dev/null || true' EXIT
    mv guest.pcap allowed.pcap
else
    grep -aq 'Network DNS destination refused' serial.log
    grep -aEq 'Cathedral kernel: initial program stopped: Returned\((2|32)\)' serial.log
    if grep -aq 'Cathedral network: verified' serial.log; then exit 1; fi
    kill -0 "$web"
    mv guest.pcap refused.pcap
fi
cp serial.log "$ANSWER.log"
NETNS
done
timeout 10 "$NETWORK/build/inspect/inspect" refused.pcap --where tcp </dev/null >denied.jsonl
test ! -s denied.jsonl
```

The tested setup used QEMU 10.0.13, LLVM 19, dnsmasq 2.91 and the
130416-byte guest ELF. The allowed run logged the matched A answer,
recovered GET, verified HTTP response and `Returned(0)`. The refused
run logged `Network DNS destination refused`. Shutdown can report
`Returned(2)` if cancellation wins or `Returned(32)` if the provider
first observes its closed request link. Both outcomes were observed.
The kernel's bundle-exit marker alone is insufficient to prove success.
