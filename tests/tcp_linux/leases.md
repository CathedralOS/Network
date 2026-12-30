# DHCPv4 renewal and server failover over TAP

The [TAP lab](README.md) also runs a reserved IPv4 address through
acquisition, ARP conflict checks, T1 renewal, T2 rebinding and expiration.
Each successful assignment must answer a DNS transaction through the
installed default gateway. The off-link service stays at 198.51.100.9
port 15353. Its answer identifies the active peer.

## Reproduce on Linux x86-64

Use the same isolated TAP prerequisites and sibling checkout, plus
dnsmasq with DHCP support. This recipe uses two successive dnsmasq
processes and two link identities. Each has a fresh in-memory lease
database and the same synthetic reservation. No physical interface or
external route is involved. Do not run the program on a shared network.

The default `--leases` mode sends real packets and jumps the client clock
to server-supplied T1, T2 and expiration deadlines after short waits.
Set `export WALL=1` before the block to use `--lease-wall`, which drives
all timers from the host monotonic clock. That exercise takes about
five minutes with the two-minute leases below.

```bash
timeout 180 omega build --build-dir build/tap tests/tcp_linux/build.omg </dev/null
unshare --user --map-root-user --net bash <<'LAB'
set -eu
ip link set lo up
log=build/tap/leases.log
: >"$log"
mode=--leases
limit=45
if [ "${WALL:-0}" = 1 ]; then mode=--lease-wall; limit=390; fi
timeout "$limit" build/tap/tcp_linux "$mode" </dev/null >"$log" 2>&1 &
client=$!
peer=
trap 'cat "$log"; kill "$client" 2>/dev/null || true; if [ -n "$peer" ]; then kill "$peer" 2>/dev/null || true; fi' EXIT
until ip link show omega-lab >/dev/null 2>&1; do
    kill -0 "$client" || exit 1
    sleep .02
done
ip link set dev omega-lab addrgenmode none
start_peer() {
    local n=$1
    ip link set omega-lab address "02:00:00:00:00:0$n" up
    ip addr add "192.0.2.$n/24" dev omega-lab
    ip addr add 198.51.100.9/32 dev omega-lab
    dnsmasq --no-daemon --conf-file=/dev/null --no-hosts --no-resolv \
        --port=15353 --address="/probe.invalid/192.0.2.$n" \
        --no-ping --log-facility=- --log-dhcp --log-queries --pid-file= \
        --leasefile-ro --dhcp-leasefile=/dev/null --dhcp-authoritative \
        --bind-interfaces --interface=omega-lab \
        --dhcp-option="option:router,192.0.2.$n" \
        --dhcp-range=192.0.2.1,192.0.2.1,255.255.255.0,2m \
        >"build/tap/peer$n.log" 2>&1 &
    peer=$!
}
stop_peer() {
    kill "$peer"
    wait "$peer" || true
    peer=
    ip -4 addr flush dev omega-lab
}
wait_marker() {
    until grep -Fq "$1" "$log"; do
        kill -0 "$client" && kill -0 "$peer" || exit 1
        sleep .05
    done
}
start_peer 2
wait_marker 'Renewed, switch to alternate'
stop_peer
start_peer 3
wait_marker 'Rebound, stop alternate'
stop_peer
wait "$client"
LAB
```

The expected sequence is

```text
Exclusive omega-lab TAP ready
Installed, primary DNS matched
Renewed, switch to alternate
Rebound, stop alternate
Expired, both routes withdrawn
```

The shell changes the link MAC and address only after the initial
unicast renewal and its DNS validation. The next unicast cannot reach
the old peer. During rebinding, the alternate answers the broadcast
and becomes the new gateway. The second peer stops after its DNS answer.
The final renewal and rebinding receive no ACK. At expiration both the
on-link and default route must be gone. The lab fixes transaction IDs,
the probe delay, the 1100 ms probe intervals and a four-second retry for
repeatability. The program exits 20–26 for policy, timer, I/O, DNS or
final validation failure.

## Packet evidence

[lease.pcap](lease.pcap) was captured with tcpdump on the isolated TAP
using the short clock mode and dnsmasq 2.91. The timestamps are capture
time. They do not reflect the client's clock jumps. To capture another
run, start `tcpdump -p -n -i omega-lab -U -w build/tap/lease.pcap 'arp or udp'`
in the same namespace after TAP creation and before starting the first
peer. Its interface disappears at program exit.

```bash
make inspect
build/inspect/inspect tests/tcp_linux/lease.pcap \
  --tsv ipv4.src,ipv4.dst,dhcp.message_type,dhcp.xid,dhcp.server_id,dhcp.lease_seconds,dhcp.renewal_seconds,dhcp.rebind_seconds \
  --where dhcp.message_type
tshark -r tests/tcp_linux/lease.pcap -Y 'dhcp || dns' \
  -o ip.check_checksum:TRUE -o udp.check_checksum:TRUE -T fields \
  -e frame.number -e ip.src -e ip.dst -e ip.checksum.status -e udp.checksum.status -e _ws.col.Info
```

| Packets | Observation |
| --- | --- |
| 1–7 | DHCP discovery through ACK, then three ARP probes |
| 8–11 | Gateway ARP and a DNS answer of 192.0.2.2 |
| 12–15 | Unicast renewal and a second DNS answer through the primary |
| 16–20 | Unanswered unicast followed by a broadcast with the same transaction ID and an ACK from 192.0.2.3 |
| 21–24 | New gateway ARP and a DNS answer of 192.0.2.3 |
| 25–26 | Unanswered unicast and broadcast after the alternate exits |

TShark reported valid IPv4 and UDP checksums on all 17 datagrams.
There is no wire message for local expiry. The program checks removal
through route lookups and a stale generation check.

## Negative control

In the short run, change only `start_peer 3` to `start_peer 4`.
The second peer now has an unapproved MAC, server IP and gateway. Its
`build/tap/peer4.log` should contain DHCPACK. No switch to that server
may occur. Replace the three lines after `start_peer 4` and before
`LAB` with the checks below.

```bash
rc=0
wait "$client" || rc=$?
test "$rc" = 26
grep -Fq 'Unexpected lease expiry' "$log"
grep -Fq 'DHCPACK' build/tap/peer4.log
! grep -Fq 'Rebound, stop alternate' "$log"
```

This produced status 26 with an ACK in the peer log. The client retained
the current lease until expiry and issued no DNS transaction through
the unapproved gateway.

The wall-clock mode also passed with dnsmasq 2.91. A separate TAP
capture showed the first unicast renewal at 60 seconds, an unanswered
unicast to the former owner at 114 seconds, and broadcast rebinding to
the new owner at 159 seconds. The final lease expired at 279 seconds.
The announced T1 and T2 intervals can vary across runs.
