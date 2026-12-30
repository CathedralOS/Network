# Accept Linux connections on two listeners

[The test program](accepting.omg) gives two owners a listener each on
one [socket service](../../stack/sockets/). One owner permits 192.0.2.2,
the other 2001:db8:1::2. Both listen on port 18181. Linux chooses
the three source ports. A caller-owned wait set tracks readable streams.

Use the [TAP lab prerequisites](README.md) and Bash with TCP redirection.
Run from the Network root. Keep the new network namespace isolated.
Omega opens an exclusive TAP and uses no host network sockets. The shell
connects only to the synthetic station. Test sequence numbers are
deterministic and unsuitable for deployment.

```bash
timeout 180 omega build --build-dir build/socket-lab tests/tcp_linux/build.omg </dev/null
set -eu
unshare --user --map-root-user --net bash <<'LAB'
set -eu
ip link set lo up
log=build/socket-lab/accept.log
: >"$log"
timeout 20 build/socket-lab/tcp_linux --accept </dev/null >"$log" 2>&1 &
server=$!
trap 'cat "$log"; kill "$server" 2>/dev/null || true' EXIT
until ip link show omega-lab >/dev/null 2>&1; do
    kill -0 "$server" 2>/dev/null || exit 1
    sleep .02
done
ip link set dev omega-lab addrgenmode none
ip link set omega-lab address 02:00:00:00:00:02 up
ip addr add 192.0.2.2/24 dev omega-lab
ip -6 addr add 2001:db8:1::2/64 dev omega-lab nodad
until grep -Fq 'Dual-stack listeners ready' "$log"; do
    kill -0 "$server" 2>/dev/null || exit 1
    sleep .02
done
exec 3<>/dev/tcp/192.0.2.1/18181
printf 'ONE' >&3
exec 4<>/dev/tcp/192.0.2.1/18181
printf 'TWO\n' >&4
exec 5<>/dev/tcp/2001:db8:1::1/18181
printf 'SIX\n' >&5
IFS= read -r -t 3 second <&4
IFS= read -r -t 3 ipv6 <&5
test "$second" = TWO && test "$ipv6" = SIX || exit 1
exec 4>&-
exec 5>&-
printf '\n' >&3
IFS= read -r -t 3 delayed <&3
test "$delayed" = ONE
exec 3>&-
printf 'Received %s, %s and %s\n' "$second" "$ipv6" "$delayed"
wait "$server"
LAB
```

The provider waits for both neighbor confirmations, then for both IPv4
handshakes to finish before the first IPv4 acceptance. It checks the
selected source ports, claims both sockets and the IPv6 connection,
and cancels both listeners. It requires five live slots at the peak
and exactly three after listener retirement.

Descriptor 3 sends only three of four expected bytes. While it stalls,
the other two clients each receive their own complete line. After
descriptor 3 supplies the newline it receives its echo. The server
checks every message, drains until each Linux peer sends FIN, shuts
down the streams and verifies all three orderly closes. It allows
three seconds from SYN to acceptance and fifteen seconds overall.

Three consecutive runs passed on Linux 6.18.64. Replacing the second
request with `BAD` and a newline caused the case to fail as expected.
The [portable suite](../../stack/sockets/tests.omg) also covers
half-open queue limits, bad checksums, stale handles, unclaimed child
expiry and FIN before application acceptance.
