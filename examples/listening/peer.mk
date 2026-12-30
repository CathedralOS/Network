# This macro runs only inside the guarded TAP namespace of tap.mk.
define connect_listener
export -f isolated
export guest_address LC_ALL=C
timeout 60 bash <<'CONNECT'
set -euo pipefail
namespace=$$(readlink /proc/self/ns/net)
test -n "$$namespace" && test "$$namespace" != "$$parent_namespace" || exit 1
wait_for() {
    until grep -aFq "$$1" listener.log; do
        if grep -aq 'user bundle exited' listener.log; then tail -12 listener.log; exit 1; fi
        sleep .02
    done
}
wait_for 'Network listener ready'
isolated
# Linux can form another source address from the router advertisement.
# Exercise a distinct denied source, then force the granted one.
if test "$$IP_VERSION" = 6; then
    peer=2001:db8:1::2
    denied=2001:db8:1::9
    subnet=2001:db8:1::/64
    route_options=(metric 256)
    ip -6 addr add "$$denied/64" nodad noprefixroute dev guest-tap
else
    peer=10.0.2.2
    denied=10.0.2.9
    subnet=10.0.2.0/24
    route_options=(scope link)
    ip -4 addr add "$$denied/24" noprefixroute dev guest-tap
fi
select_source() {
    ip -"$$IP_VERSION" route replace "$$subnet" dev guest-tap src "$$1" "$${route_options[@]}"
    isolated
    ip -"$$IP_VERSION" route get "$$guest_address" >"listener/route-$$1.log"
    grep -Fq "src $$1 " "listener/route-$$1.log"
}
ip -o addr show dev guest-tap >listener/addresses.log
select_source "$$denied"
status=0
timeout 2 bash -c 'exec 3<>"/dev/tcp/$$guest_address/18180"' || status=$$?
test "$$status" = 124
select_source "$$peer"
exec 3<>"/dev/tcp/$$guest_address/18180"
printf HOLD >&3
wait_for 'Network listener paused after two bytes'
isolated
exec 4<>"/dev/tcp/$$guest_address/18180"
printf 'ONE\n' >&4
IFS= read -r -t 5 reply <&4
test "$$reply" = ONE
exec 4>&-
wait_for 'Network listener revoked and reopened'
isolated
# A fixed Linux source port lets the next two attempts repeat the exact
# four-tuple even though the first stream remains open.
endpoint="TCP4:$$guest_address:18180,sourceport=28180"
if test "$$IP_VERSION" = 6; then endpoint="TCP6:[$$guest_address]:18180,sourceport=28180"; fi
coproc malformed { exec "$$SOCAT" -T5 - "$$endpoint" 2>listener/reset.log; }
malformed_pid=$$malformed_PID
wait_for 'Network listener reused slot and denied stale handle'
# Linux still owns the original socket. Its next bytes must not
# advance the replacement connection or trigger any response.
printf 'LATE\n' >&3
sleep .08
printf 'BAD!' >&"$${malformed[1]}"
wait_for 'Network listener reset malformed connection'
status=0
wait "$$malformed_pid" || status=$$?
test "$$status" = 1
grep -Fq 'Connection reset by peer' listener/reset.log
exec 3>&-
isolated
# Even with room in the backlog, the old tuple receives no reply.
status=0
timeout .7 "$$SOCAT" -u /dev/null "$$endpoint" 2>listener/held.log || status=$$?
test "$$status" = 124
wait_for 'Network listener tuple delay expired'
isolated
coproc fresh { exec "$$SOCAT" -T5 - "$$endpoint" 2>listener/fresh.log; }
fresh_pid=$$fresh_PID
sending=$${fresh[1]}
printf 'NEW\n' >&"$$sending"
IFS= read -r -t 5 reply <&"$${fresh[0]}"
test "$$reply" = NEW
exec {sending}>&-
wait "$$fresh_pid"
wait_for 'Network listener verified both accounts and two closes'
CONNECT
endef

SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:

# Compare a complete lab exchange, including the old Linux socket's
# late bytes, with the independent peer's wire trace.
define check_connections
	timeout 10 "$$inspect" "$$capture" --tsv tcp.src_port,tcp.dst_port,tcp.flags,tcp.checksum_status,tcp.payload --where tcp </dev/null >"$$summary"
	timeout 10 "$$inspect" "$$capture" --tsv tcp.dst_port,tcp.flags --where \
	    'tcp && (ipv4.src==10.0.2.9 || ipv6.src==2001:db8:1::9 || ipv4.dst==10.0.2.9 || ipv6.dst==2001:db8:1::9)' </dev/null >"$$summary.denied"
	awk -v require_reuse="$$require_reuse" -F '\t' '
	    FNR==1 {next}
	    FNR==NR {if ($$2!=18180 || $$3!=2) bad=1; denied[$$1]=1; attempted++; refused=$$1; next}
	    $$5!=2 {bad=1}
	    denied[$$1] {next}
	    $$3==18180 && $$4==2 && reset && $$2==28180 && ordinal[$$2]==3 {
	        if (!refused_reuse) {refused_reuse=$$1; next}
	        delete ordinal[$$2]
	    }
	    $$3==18180 && $$4==2 && !ordinal[$$2] {ordinal[$$2]=++connections; opened[connections]=$$1}
	    $$3==18180 {
	        client=ordinal[$$2]
	        if (!client) bad=1
	        if ($$4==16 && !established[client]) established[client]=$$1
	        if ($$4==17 && !closing[client]) closing[client]=$$1
	        if ($$4==16 && ended[client]) acknowledged[client]=$$1
	        if (client==1 && $$6=="484f4c44") paused=$$1
	        if (client==2 && $$6=="4f4e450a") first=$$1
	        if (client==1 && $$6=="4c4154450a" && !late) late=$$1
	        if (client==3 && $$6=="42414421") malformed=$$1
	        if (client==4 && $$6=="4e45570a") fresh=$$1
	        next
	    }
	    $$2==18180 {
	        client=ordinal[$$3]
	        if (!client || (client==1 && late) || (client==3 && refused_reuse)) bad=1
	        if ($$4==18 && !offered[client]) offered[client]=$$1
	        if ($$4==17) ended[client]=$$1
	        if (client==2 && $$6=="4f4e450a") echo_one=$$1
	        else if (client==4 && $$6=="4e45570a") echo_new=$$1
	        else if ($$6!="") bad=1
	        if (client==3 && $$4==20) reset=$$1
	        next
	    }
	    {bad=1}
	    END {
	        for (client=1;client<=4;client++) {
	            if (!(opened[client]<offered[client] && offered[client]<established[client])) bad=1
	        }
	        before=refused<opened[1] && established[1]<paused && paused<opened[2] && established[2]<first && first<echo_one
	        closed=echo_one<closing[2] && closing[2]<ended[2] && ended[2]<acknowledged[2]
	        reuse=acknowledged[2]<opened[3] && established[3]<late && late<malformed && malformed<reset
	        if (refused_reuse && !(reset<refused_reuse && refused_reuse<opened[4] && ordinal[28180]==4)) bad=1
	        if (require_reuse && !refused_reuse) bad=1
	        after=reset<opened[4] && established[4]<fresh && fresh<echo_new
	        finished=echo_new<closing[4] && closing[4]<ended[4] && ended[4]<acknowledged[4]
	        exit bad || !attempted || connections!=4 || !before || !closed || !reuse || !after || !finished
	    }' "$$summary.denied" "$$summary"
endef

.PHONY: verify replay
verify:
	@grep -aFq 'Network listener supervisor has no device' listener.log
	grep -aFq 'Network listener reused slot and denied stale handle' listener.log
	grep -aFq 'Network listener tuple delay expired' listener.log
	grep -aFq 'Network listener verified both accounts and two closes' listener.log
	grep -aFq 'Network listener device released' listener.log
	grep -aFq 'Cathedral kernel: initial program stopped: Returned(0)' listener.log
	capture=listener.pcap
	inspect="$$NETWORK/build/inspect/inspect"
	require_reuse=1
	summary=listener/segments.tsv
	$(check_connections)
	timeout 10 tshark -r "$$capture" -o tcp.check_checksum:TRUE -Y tcp -Tfields -e frame.number -e tcp.srcport -e tcp.dstport -e tcp.flags -e tcp.checksum.status -e tcp.payload </dev/null |
	    while IFS=$$'\t' read -r packet source destination flags checksum payload; do
	        test "$$checksum" = 1
	        printf '%s\t%s\t%s\t%d\t2\t%s\n' "$$packet" "$$source" "$$destination" "$$flags" "$$payload"
	    done >listener/tshark.tsv
	tail -n +2 "$$summary" | cmp - listener/tshark.tsv
	timeout 10 tshark -r "$$capture" -Y 'tcp && (ip.addr == 10.0.2.9 || ipv6.addr == 2001:db8:1::9)' -Tfields -e frame.number </dev/null >listener/denied.tsv
	tail -n +2 "$$summary.denied" | cut -f1 | cmp - listener/denied.tsv
	echo 'PASS: four Linux connections, late data, reset, timed tuple reuse, two FIN exchanges'

replay:
	@inspect=build/inspect/inspect
	for family in 4 6; do
	    require_reuse=0
	    capture="examples/listening/ipv$$family.pcap"
	    summary="build/listener-$$family.tsv"
	    $(check_connections)
	    require_reuse=1
	    capture="examples/listening/reuse$$family.pcap"
	    summary="build/listener-reuse-$$family.tsv"
	    $(check_connections)
	done
