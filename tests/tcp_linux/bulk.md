# Sustained TCP with three Linux peers

Run the [listener lab](listener.md) first. This longer variant uses
the same routed Omega listener, Ethernet frames and exclusive TAP.
Three Linux curl processes fetch distinct 16 MiB responses over a single
link. All three streams must be active at once. The lab ends only after
three clean closes and an exact comparison of every body byte.

* A reads at 96 KiB/s and pauses entirely for four seconds. A small
  receive buffer makes Linux advertise a zero window. Omega must keep
  sending new data on B and C while A advertises zero, then finish A.
* B loses roughly one original segment per half MiB. The harness drops
  every 1024th eligible payload starting at number 256, after TCP
  commits the send and before the TAP write. It requires a retry on the
  exact port and sequence before scheduling another loss. Only segments
  larger than the maximum TCP header count. At least 30 omissions and
  matching retries are required.
* C runs without deliberate loss or throttling. Its 31-byte repeated
  pattern differs from A and B. The period crosses MSS boundaries, TCP
  ring wraps and application writes. Each response generator retains
  3968 bytes plus a cursor.

The link must age during the transfers. After initial resolution every
unicast ARP or NDP probe must elicit a confirmed reply. Falling back to
broadcast or multicast resolution fails the lab. Linux can omit the
target MAC option on unicast solicited Neighbor Advertisements.

## Reproduce

Use Linux x86-64, Bash, curl, coreutils, iproute2, `cmp`, user and network
namespaces, IPv6, and `/dev/net/tun` as in the [TAP lab](README.md). Use
a kernel with a per-network-namespace writable `tcp_rmem` (tested on
Linux 6.18.64). The receive-buffer limit below applies inside the disposable
namespace only. Keep the `unshare` wrapper. Allow about three minutes
and 64 MiB of output per family. The script runs IPv4 by default.
Run it again with `export V6=1` to exercise IPv6.

```bash
timeout 180 omega build --build-dir build/bulk tests/tcp_linux/build.omg </dev/null
unshare --user --map-root-user --net bash <<'LAB'
set -eu
ip link set lo up
printf '4096 32768 32768\n' >/proc/sys/net/ipv4/tcp_rmem
mode=--bulk
url=http://192.0.2.1:18181/
if [ "${V6:-0}" = 1 ]; then
    mode=--bulk6
    url='http://[2001:db8:1::1]:18181/'
fi
dir=build/bulk/"$mode"-bounded
mkdir -p "$dir"
log="$dir/listener.log"
: >"$log"
timeout 440 build/bulk/tcp_linux "$mode" </dev/null >"$log" 2>&1 &
server=$!
cleanup() {
    cat "$log"
    while read -r job; do
        kill -CONT "$job" 2>/dev/null || true
        kill "$job" 2>/dev/null || true
    done < <(jobs -p)
}
trap cleanup EXIT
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
clients=()
for pair in A:44000 B:44001 C:44002; do
    id=${pair%:*}
    limit=()
    if [ "$id" = A ]; then limit=(--limit-rate 96k); fi
    curl --noproxy '*' --max-time 405 --http1.1 -fsS --local-port "${pair#*:}" \
        "${limit[@]}" -o "$dir/$id" -w '%{http_code} %{size_download} %{time_total}\n' \
        "$url" >"$dir/$id.status" &
    clients+=("$!")
done
sleep .3
kill -STOP "${clients[0]}"
sleep 4
kill -CONT "${clients[0]}"
for job in "${clients[@]}"; do wait "$job"; done
wait "$server"
for id in A B C; do
    echo "$id $(cat "$dir/$id.status")"
    grep -q '^200 16777216 ' "$dir/$id.status"
    head -c 16777216 < <(yes "Omega flow $id 0123456789abcdef!") >"$dir/expected"
    cmp "$dir/expected" "$dir/$id"
done
LAB
```

Each status line must show HTTP 200 and 16777216 bytes. The third
number is curl's elapsed time in seconds. The test measures correctness,
and makes no throughput claims. Server exit 12 indicates the 420-second
deadline, 31 a reset or expiration, 32 incorrect concurrency or closure,
33 insufficient loss or recovery, 34 failed neighbor refresh, 35 no
zero window, and 36 no concurrent data progress on B or C while A was
blocked. The processes use fixed test addresses, ports and initial
sequence numbers in an isolated link. No external server, DNS, proxy,
or physical network is required.
