# Routed TCP against Linux

This optional Linux x86-64 test puts the Omega stack on one side of a
fresh TAP link and the Linux kernel on the other. The Omega program uses
the Cathedral Ethernet Frame type, scoped routes, ARP or NDP, the windowed
TCP endpoint and Network's HTTP parser. Python's standard HTTP server
provides the independent Linux TCP peer. The test uses no physical link,
resolvers, public hosts or bridges. The fixed TAP name requires exclusive
creation. The kernel removes it when the program closes the descriptor.

Use a disposable user and network namespace with `/dev/net/tun`, IPv6,
`unshare`, iproute2 and Python 3.11+. The shell creates the isolated
namespace. The program itself does not unshare. Do not run it directly on
a shared network. This test is separate from the portable package suite.
With the sibling Cathedral checkout and Omega environment described in
the repository README, run from the Network root in Bash.

```bash
timeout 120 omega build --build-dir build/tap tests/tcp_linux/build.omg </dev/null
mkdir -p build/tap/www
printf '0123456789abcdef%.0s' {1..512} >build/tap/www/body

unshare --user --map-root-user --net bash <<'LAB'
set -eu
ip link set lo up
timeout 30 build/tap/tcp_linux </dev/null &
client=$!
until ip link show omega-lab >/dev/null 2>&1; do
    kill -0 "$client" 2>/dev/null || exit 1
    sleep .02
done
ip link set omega-lab address 02:00:00:00:00:02 up
ip addr add 192.0.2.2/24 dev omega-lab
ip -6 addr add 2001:db8:1::2/64 dev omega-lab nodad
python3 -m http.server 18180 --protocol HTTP/1.1 --bind 192.0.2.2 --directory build/tap/www &
v4=$!
python3 -m http.server 18180 --protocol HTTP/1.1 --bind 2001:db8:1::2 --directory build/tap/www &
v6=$!
trap 'kill "$v4" "$v6" 2>/dev/null || true' EXIT
wait "$client"
LAB
```

## Evidence and limits

The client uses source port 49152 at 192.0.2.1 and 2001:db8:1::1. The
initial sequence number is fixed just before wrap. For each family the
driver withholds the first outbound HTTP request frame after polling.
The retransmission timer must produce a retry. After sending that retry
the application pauses reads for 500 ms, draining just enough for an
additional full MSS if the peer stalls on a small window. It requires
a zero-window ACK, reopens the window, validates a single HTTP 200 with
the exact 8192 body bytes and completes passive TCP shutdown. The drop
is before the TAP, so a capture on the TAP sees only the retry. Each
exchange is bounded to 12 seconds and 12000 driver iterations.

Tested on Linux 6.18.64 and Python 3.12.14. Three consecutive runs
completed both exchanges. TShark also identified TCP ZeroWindow ACKs in
a separate TAP capture. Creating a TAP named omega-lab first in the
namespace produced exit 3 as expected. Success prints

```text
Exclusive omega-lab TAP ready
IPv4 HTTP validated, retransmission and zero window observed
IPv6 HTTP validated, retransmission and zero window observed
```

Exit 2 or 3 indicates TAP setup failure. Exit 4 is route or open failure,
5 is deadline exhaustion, 6 is receive or control reply failure, 7 is
application validation failure, 8 indicates missing loss or window
evidence, and 9 or 10 indicates output failure. The private lab uses
fixed addresses, sequence numbers and ports only for this synthetic
test. It does not boot a Cathedral kernel.
