# Concurrent sockets against Linux

[The Omega application](sockets.omg) drives the [standalone socket service](../../stack/sockets/)
over the existing exclusive test TAP. It uses the same fixed addresses
and [HTTP response check](response.omg) as the single-client lab. Each
of two owners gets a UDP socket for DNS and a TCP socket for HTTP.
A third owner cancels a DNS request and leaves another socket idle for
250 ms. A fourth owner loses its grant. All seven sockets share one
provider and one link.

Use the [TAP lab prerequisites](README.md), dnsmasq and Python 3.11+.
Only the shared test harness requires the sibling Cathedral checkout.
The service and its portable tests are independent of Cathedral. Keep
the namespace private. No bridge, external resolver, route or public peer
is needed. The Omega program does not create a namespace itself.

```bash
timeout 180 omega build --build-dir build/socket-lab tests/tcp_linux/build.omg </dev/null
set -eu
mkdir -p build/socket-lab/www
printf '0123456789abcdef%.0s' {1..512} > build/socket-lab/www/body
unshare --user --map-root-user --net bash <<'LAB'
set -eu
ip link set lo up
timeout 25 build/socket-lab/tcp_linux --sockets </dev/null &
client=$!
peers=("$client")
trap 'kill "${peers[@]}" 2>/dev/null || true' EXIT
until ip link show omega-lab >/dev/null 2>&1; do
    kill -0 "$client" 2>/dev/null || exit 1
    sleep .02
done
ip link set dev omega-lab addrgenmode none
ip link set omega-lab address 02:00:00:00:00:02 up
ip addr add 192.0.2.2/24 dev omega-lab
ip -6 addr add 2001:db8:1::2/64 dev omega-lab nodad
LD_LIBRARY_PATH="${DNS_LIB:-${LD_LIBRARY_PATH:-}}" "${DNSMASQ:-dnsmasq}" \
    --no-daemon --conf-file=/dev/null --no-resolv --no-hosts --log-queries \
    --log-facility=- --pid-file= --bind-interfaces --interface=omega-lab \
    --port=18153 --address=/socket.invalid/192.0.2.2 \
    --address=/socket.invalid/2001:db8:1::2 --local-ttl=60 &
peers+=("$!")
for peer in 192.0.2.2 2001:db8:1::2; do
    python3 -m http.server 18180 --protocol HTTP/1.1 --bind "$peer" --directory build/socket-lab/www &
    peers+=("$!")
done
wait "$client"
LAB
```

The two TCP handshakes and DNS lookups progress concurrently. The
addresses are authorized before opening. Both applications verify the
answer, name, transaction, type and TTL before writing the HTTP request.
Both use the wait set. The harness omits the first IPv4 GET frame before
writing to the TAP, requires a TCP retransmission, and verifies every
byte of each 8192-byte HTTP body. The IPv6 peer can complete while IPv4
waits for its timer. Both active flows close after EOF.

After sending the two additional DNS queries from port 49153, the
harness cancels one handle and revokes the other owner's grant before
reading the next frame. It verifies the corresponding late DNS replies
on the link and requires the dispatcher to discard them. The idle socket
must expire. The test checks a high water of seven, two graceful closures,
one cancellation, one revocation, one expiry and two remaining DNS
sockets. Final revocations release all storage.

Three consecutive runs passed with Linux 6.18.64, Python 3.12.14 and
dnsmasq 2.91. Omitting the IPv6 HTTP peer produced exit 12 on a TCP
reset. Replacing the IPv4 answer with 192.0.2.9 also failed as expected.
The exact failure code can depend on which DNS reply arrives first.
The portable tests cover slot and byte quotas, packet loss, wrong scope,
clock regression, simultaneous wait events and cache reclamation.
