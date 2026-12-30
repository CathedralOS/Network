# Concurrent Linux clients against an Omega listener

These opt-in modes of the [TAP lab](README.md) run a single-address
[Cathedral Frame listener](../../integrations/cathedral#listening-for-several-tcp-clients).
Use the same isolated Linux setup, Bash with TCP redirection, curl,
iproute2, util-linux and a sibling Cathedral checkout. The test opens
no host network sockets in Omega. The Linux clients run inside the fresh
network namespace and connect only to the synthetic station. Do not run
the TAP program on a shared network.

## Reproduction

From Network's root, run once with `V6` unset and once after
`export V6=1`. The TAP is destroyed at exit.

```bash
timeout 180 omega build --build-dir build/tap tests/tcp_linux/build.omg </dev/null
unshare --user --map-root-user --net bash <<'LAB'
set -eu
ip link set lo up
host=192.0.2.1
url=http://192.0.2.1:18181/
mode=--listen
if [ "${V6:-0}" = 1 ]; then
    host=2001:db8:1::1
    url='http://[2001:db8:1::1]:18181/'
    mode=--listen6
fi
log=build/tap/listener.log
: >"$log"
timeout 28 build/tap/tcp_linux "$mode" </dev/null >"$log" 2>&1 &
server=$!
trap 'cat "$log"; kill "$server" 2>/dev/null || true' EXIT
until ip link show omega-lab >/dev/null 2>&1; do
    kill -0 "$server" || exit 1
    sleep .02
done
ip link set dev omega-lab addrgenmode none
ip link set omega-lab address 02:00:00:00:00:02 up
ip addr add 192.0.2.2/24 dev omega-lab
ip -6 addr add 2001:db8:1::2/64 dev omega-lab nodad
until grep -Fq 'Accepting Linux clients' "$log"; do
    kill -0 "$server" || exit 1
    sleep .02
done
exec 3<>"/dev/tcp/$host/18181"
printf 'GET /stall ' >&3
exec 4<>"/dev/tcp/$host/18181"
printf 'GET /split HTTP/1.1\r\n' >&4
bad=$(curl --noproxy '*' --max-time 3 -sS -w '%{http_code}' -X 'B@D' "$url")
echo "Malformed result $bad"
test "$bad" = BAD400
printf -v padding 'a%.0s' {1..600}
long=$(curl --noproxy '*' --max-time 3 -sS -w '%{http_code}' -H "X-Padding: $padding" "$url")
echo "Oversized result $long"
test "$long" = BAD400
good=$(curl --noproxy '*' --max-time 3 -sS -w '%{http_code}' "$url")
echo "Concurrent result $good"
test "$good" = OK200
printf 'Host: fixture.invalid\r\nConnection: close\r\n\r\n' >&4
IFS= read -r -t 3 line <&4
test "$line" = $'HTTP/1.1 200 OK\r'
while IFS= read -r -t 3 line <&4 && [ "$line" != $'\r' ]; do :; done
IFS= read -r -N 2 -t 3 body <&4
echo "Delayed result $body"
test "$body" = OK
exec 4>&-
wait "$server"
exec 3>&-
LAB
```

## What passes

The server requires five admissions, three active at the peak, at least one
slot reused, four orderly closes and one expiry. File descriptor 3 leaves
an incomplete request until its four-second idle timeout. Descriptor 4
delays the second half of a valid request. While both are open, three curl
processes use their own Linux TCP connections in sequence. A malformed
method and an incomplete 512-byte request prefix receive HTTP 400. The
next complete request and the delayed request both receive HTTP 200. The
response body is checked on every completed request.

The driver uses fixed synthetic addresses and deterministic initial
sequence numbers. It primes the neighbor mapping before accepting clients,
runs for at most 18 seconds or 18,000 iterations and waits for each
client's FIN before closing that stream. The lab parser processes one
request per connection. The test separately counts the HTTP parser's
invalid result and the oversized prefix. A new generation gets a fresh
application buffer and parser. Inactive handles cannot access a successor.
The server reports 11 for setup failure, 12 for deadline exhaustion,
13–15 for input, application or output failure and 16 for incorrect final
counts.

Three consecutive runs of each mode passed on Linux 6.18.64. These runs
exercise the current Omega stack and a kernel TCP peer over Ethernet.
They do not require a booted Cathedral guest.
