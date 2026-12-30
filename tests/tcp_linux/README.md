# Routed TCP against Linux

See [the dual-stack accept lab](accept.md) for concurrent Linux clients
using two authorized listeners in one standalone service.

See [the mixed socket lab](sockets.md) for one service driving concurrent
IPv4 and IPv6 DNS and HTTP with four owner accounts.

See [cumulative grant limits](allowance.md) for a partial TCP write
and a read cutoff across two connections beside a second owner.

See [TCP segment sizing](throughput.md) to compare 4 KiB and 1 MiB
transfers with a fixed MSS and a route-derived MSS.

See [the Linux PMTU test](pmtu.md) for a private router reducing a
1500-byte packet to smaller TCP retries over a 1280-byte hop.

See [duplicate reports](dsack.md) for a repeated Linux echo and the
peer counter confirming it received Omega's DSACK.

See [tail loss](tail.md) for a lost final segment, a lost probe
and a Linux duplicate SACK after suppression of the original ACK.

See [short TCP responses](recovery.md) for early retransmission,
reordering, missing tail data and a larger SACK flight.

See [TCP timestamps](timestamps.md) for a Linux client and server,
one dropped segment, a zero origin, wrap and SACK evidence.

See [idle TCP](idle.md) for one responsive Linux socket, one lost
probe reply and one silent path on each IP family.

See [the sustained TCP lab](bulk.md) for three concurrent 16 MiB responses,
zero-window backpressure, repeated loss and unicast neighbor refresh.

See [the IPv6 router lab](routers.md) to keep one UDP channel across
two default route withdrawals and a restoration. A second run requires
rejection of an unexpected router MAC before the first send.

See [TCP over two routers](handover.md) for one connection across IPv6
route changes, a dropped data segment and a wrap in sequence numbers.

See [silent router failure](silent.md) to drop neighbor probes and data
without withdrawing either route. The same socket recovers on the
secondary or reports failure if both are silent.

See [the lease lab](leases.md) for DHCP renewal, gateway failover and expiry.

See [the listener lab](listener.md) to run several Linux clients against
the Omega server. The procedure below exercises the Omega client instead.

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
the repository README, run from the Network root in Bash. To require
live DHCPv4 acquisition and IPv6 SLAAC as well, install a DHCP and RA
capable dnsmasq binary and set `export ASSIGN=1` first. The default
uses static addresses. Both modes send HTTP only to the Linux peer.

```bash
timeout 120 omega build --build-dir build/tap tests/tcp_linux/build.omg </dev/null
mkdir -p build/tap/www
printf '0123456789abcdef%.0s' {1..512} >build/tap/www/body

unshare --user --map-root-user --net bash <<'LAB'
set -eu
ip link set lo up
mode=()
if [ "${ASSIGN:-0}" = 1 ]; then mode=(--assigned); fi
timeout 55 build/tap/tcp_linux "${mode[@]}" </dev/null &
client=$!
until ip link show omega-lab >/dev/null 2>&1; do
    kill -0 "$client" 2>/dev/null || exit 1
    sleep .02
done
ip link set dev omega-lab addrgenmode none
ip link set omega-lab address 02:00:00:00:00:02 up
ip addr add 192.0.2.2/24 dev omega-lab
ip -6 addr add 2001:db8:1::2/64 dev omega-lab nodad
peers=()
trap 'kill "${peers[@]}" 2>/dev/null || true' EXIT
if [ "${ASSIGN:-0}" = 1 ]; then
    ip -6 addr add fe80::2/64 dev omega-lab nodad
    dnsmasq --no-daemon --conf-file=/dev/null --port=0 --no-hosts --no-resolv \
        --no-ping --log-facility=- --log-dhcp --pid-file= --leasefile-ro \
        --dhcp-leasefile=/dev/null --bind-interfaces --interface=omega-lab \
        --dhcp-range=192.0.2.1,192.0.2.1,255.255.255.0,1h \
        --dhcp-range=2001:db8:1::,ra-only,64,1h --enable-ra &
    peers+=("$!")
fi
python3 -m http.server 18180 --protocol HTTP/1.1 --bind 192.0.2.2 --directory build/tap/www &
peers+=("$!")
python3 -m http.server 18180 --protocol HTTP/1.1 --bind 2001:db8:1::2 --directory build/tap/www &
peers+=("$!")
wait "$client"
LAB
```

## Assignment before connection

In assigned mode each family has a separate 12-second setup deadline.
The adapter uses the same route table for address installation and TCP.
It rejects unexpected addresses and requires at least the full test's
remaining preferred lifetime. The synthetic MACs, DHCP transaction ID,
router address, IPv6 prefix, interface identifier, initial delay and
probe intervals are fixed for this test. There is no static fallback.

A dnsmasq 2.91 run showed DHCP Discover, Offer, Request, ACK, three ARP
Probes and gateway resolution. IPv6 showed Router Solicitation and
Advertisement, a DAD solicitation from :: and neighbor resolution.
After DAD the client now requires a fresh advertisement extending both
the router and address deadlines. It repeats Router Solicitation every
four seconds within the setup budget. Both
families completed HTTP with loss and backpressure. The advertisement
and matching DAD bytes are also replayed by `test_router_bootstrap`.
dnsmasq may log a device error during cleanup when the TAP disappears.

For a negative check, add
`ip -6 addr add 2001:db8:1::1/64 dev omega-lab nodad` immediately after
assigning fe80::2. With the same dnsmasq peer the IPv4 request succeeded
and the IPv6 conflict stopped the test with status 4 before IPv6 HTTP.
A separate negative run with `--ra-param=omega-lab,60,0` on dnsmasq
received advertisements with zero router lifetime. IPv4 still passed.
IPv6 exhausted its setup budget and returned status 4. This lab requires
router renewal even though the HTTP peer itself is on-link.

## Evidence and limits

The client uses source port 49152 at 192.0.2.1 and 2001:db8:1::1. The
initial sequence number is fixed just before wrap. For each family the
driver withholds the first outbound HTTP request frame after polling.
The retransmission timer must produce a retry. After sending that retry
the application lets queued partial segments fill its buffer. After
100 ms it can drain just enough for another MSS if the peer stalls on
a small window. It requires a zero-window ACK, waits another 500 ms,
reopens the window, validates a single HTTP 200 with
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

Exit 2 or 3 indicates TAP setup failure. Exit 4 is assignment, route or open failure,
5 is deadline exhaustion, 6 is receive or control reply failure, 7 is
application validation failure, 8 indicates missing loss or window
evidence, and 9 or 10 indicates output failure. The private lab uses
fixed addresses, sequence numbers and ports only for this synthetic
test. It does not boot a Cathedral kernel.
