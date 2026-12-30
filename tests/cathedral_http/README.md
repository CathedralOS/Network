# HTTP after a lost TCP segment in a Cathedral guest

This optional lab extends the [isolated UDP exchange](../cathedral_guest).
The historical guest opens a TCP connection through QEMU's emulated
VirtIO-net adapter, sends a real HTTP/1.1 request and deliberately drops
the first segment carrying the reply. A current Omega server accepts one
loopback connection and uses [Network's HTTP parser](../../protocols/http)
to recognize the request. Both endpoints must complete their checks.

For [the current-kernel guest](../../examples/cathedral/), this peer also
accepts the exact `GET /stream` fixture and sends a fixed 8192-byte body
consisting of 1024 copies of `NET-HTTP`. The optional `--alter` mode only
accepts this second request and changes the last byte to `X` without
changing the HTTP status, length or FIN. The guest must reject it.

## Replay without booting

[exchange.pcap](exchange.pcap) is an Ethernet filter dump from QEMU
10.0.13 with the firmware and tools in the UDP lab. From Network's root,
`make integration` checks the inspector's output against
[follow.jsonl](follow.jsonl). To inspect the wire independently, run

```bash
build/inspect/inspect tests/cathedral_http/exchange.pcap --follow 13 --http
tshark -r tests/cathedral_http/exchange.pcap -Y tcp \
  -o tcp.check_checksum:TRUE -o ip.check_checksum:TRUE -T fields \
  -e frame.number -e frame.time_relative -e ip.checksum.status -e tcp.checksum.status -e _ws.col.Info
```

| Records | On the guest side of the proxy |
| --- | --- |
| 13–15 | SYN, SYN/ACK and ACK on guest port 41673 and gateway port 18181 |
| 16–17 | 69 bytes for `GET /guest` and acknowledgement |
| 18–19 | 65 bytes for `200 OK` followed by FIN. The guest discards the data once and ignores the out-of-order FIN |
| 20 | Retransmitted data with FIN after 1.42 seconds |
| 21–22 | Guest FIN/ACK and final peer ACK |

TShark reports valid IPv4 and TCP checksums for all ten packets. The
inspector reports 130 bytes of observed response data, 65 repeated bytes
and a single 65-byte HTTP response. Its 57-byte header and eight-byte body
are attributed to record 18, the first copy seen on the wire. The guest
consumes record 20. This distinction matters when correlating an endpoint
log with a capture. Packet numbers and timing can differ on a new boot.

## Reproduce on Linux x86-64

Before switching compilers for the UDP lab, build the additional host
peer from this repository with its regular Omega compiler.

```bash
timeout 120 omega build --build-dir build/http-peer tests/cathedral_http/build.omg </dev/null
export HTTP_PEER="$PWD/build/http-peer/cathedral_http"
```

Follow the [UDP lab](../cathedral_guest/README.md) through the successful
challenge, keeping the same environment. Its historical Omega and Cathedral
revisions, QEMU, OVMF, LLVM, host peer, paths and namespace requirements
all apply. The patch below applies **after** the UDP patch. Run it once in
that disposable checkout. Keep the patched guest inside a fresh network
namespace with only loopback because slirp restriction is disabled there.

```bash
cd "$LAB/echo"
git apply "$NETWORK/tests/cathedral_http/historical.patch"
timeout 150 "$OMEGA_BIN" --check --verify source/distribution/lab/network/native/build.omg </dev/null
unshare --user --map-root-user --net bash <<'NETNS'
set -eu
ip link set lo up
dir="$PWD/build/boot-harness-rs/network-test"
mkdir -p "$dir"; : >"$dir/serial.log"
timeout 2400 build/tools/harness/omega-program --boot "$PWD" "$OMEGA_BIN" linux_x86_64 network-test 60000 256 "$QEMU" "$OVMF" "$OMEGA_LIBRARY_ROOT" "$LLVM_BIN" </dev/null >../cathedral-network-echo.log 2>&1 &
job=$!
while kill -0 "$job" 2>/dev/null && [ ! -s "$dir/serial.log" ]; do sleep .5; done
while kill -0 "$job" 2>/dev/null && ! grep -aq 'VirtIO-net UDP challenge ready' "$dir/serial.log" 2>/dev/null; do sleep .05; done
peer=1
http=1
if grep -aq 'VirtIO-net UDP challenge ready' "$dir/serial.log"; then
    : >"$dir/http.log"
    timeout 20 "$HTTP_PEER" </dev/null >"$dir/http.log" 2>&1 &
    http_job=$!
    while kill -0 "$http_job" 2>/dev/null && ! grep -aq 'HTTP peer ready' "$dir/http.log"; do sleep .01; done
    timeout 6 "$PEER" </dev/null && peer=0
    wait "$http_job" && http=0
    cat "$dir/http.log"
fi
guest=0
wait "$job" || guest=$?
tail -12 ../cathedral-network-echo.log | cut -c1-240
tail -18 "$dir/serial.log"
echo http=$http host=$peer guest=$guest
test "$http" = 0 && test "$peer" = 0 && test "$guest" = 0
NETNS
```

Expect `http=0 host=0 guest=0` with the peer reporting
`Received GET /guest and sent NET-HTTP`. Look for all three guest markers
in order.

```text
VirtIO-net HTTP GET sent
VirtIO-net TCP dropped first response segment
VirtIO-net HTTP response matched and TCP closed
```

To capture a fresh run, repeat the namespace block after staging, replacing
the harness command with the [UDP lab's QEMU capture command](../cathedral_guest/README.md#evidence).
The file is `$LAB/echo/build/boot-harness-rs/network-test/net.pcap`.
Use `inspect FILE --conversations` to find the new first packet number.

As a negative control, run only the UDP peer using the original UDP
namespace block against this extended guest. The UDP exchange still
succeeds. On the tested slirp version the gateway returns RST/ACK on
the SYN, the guest returns 31 and the harness fails the run.

## Limits

The guest uses the old compiler's wire primitives and device grant.
[historical.patch](historical.patch) is a test fixture for one fixed
IPv4 tuple, fixed initial sequence number and two byte strings. It
checks both checksums, lengths, tuple, sequence and acknowledgement
numbers. It accepts in-order response prefixes after the drop, verifies
the exact response and waits for the last ACK with bounded polling.
There is no resolution of `omega.invalid`. It appears only in the Host
header. The peer listens on 127.0.0.1:18181, bounds input to 128 bytes and
uses an external process deadline. QEMU proxies TCP, so the observed
retransmission is slirp's. This exercise does not run the current
[windowed TCP endpoint](../../stack/endpoints/tcp_window) in the guest or
establish that current Cathedral boots. See the
[Linux peer tests](../tcp_linux) for the current endpoint on a real TAP.
