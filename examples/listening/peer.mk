# This macro runs only inside the guarded TAP namespace of tap.mk.
define connect_listener
export -f isolated
export guest_address
timeout 60 bash <<'CONNECT'
set -euo pipefail
test "$$(readlink /proc/self/ns/net)" != "$$parent_namespace"
wait_for() {
    until grep -aFq "$$1" listener.log; do
        if grep -aq 'user bundle exited' listener.log; then tail -12 listener.log; exit 1; fi
        sleep .02
    done
}
wait_for 'Network listener ready'
isolated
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
exec 5<>"/dev/tcp/$$guest_address/18180"
wait_for 'Network listener reused slot and denied stale handle'
# Linux still owns the original socket. Its next bytes must not
# advance the replacement connection or trigger any response.
printf 'LATE\n' >&3
sleep .08
printf 'BAD!' >&5
wait_for 'Network listener reset malformed connection'
read_status=0
IFS= read -r -t 3 reply <&5 2>listener/reset.log || read_status=$$?
test "$$read_status" = 1
grep -Fq 'Connection reset by peer' listener/reset.log
exec 5>&-
exec 3>&-
isolated
exec 6<>"/dev/tcp/$$guest_address/18180"
printf 'NEW\n' >&6
IFS= read -r -t 5 reply <&6
test "$$reply" = NEW
exec 6>&-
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
	awk -F '\t' '
	    NR==1 {next}
	    $$5!=2 {bad=1}
	    $$3==18180 && $$4==2 && !ordinal[$$2] {ordinal[$$2]=++connections}
	    $$3==18180 {
	        client=ordinal[$$2]
	        if (!client) bad=1
	        if (client==1 && $$6=="484f4c44") paused=$$1
	        if (client==2 && $$6=="4f4e450a") first=$$1
	        if (client==3 && $$4==16 && !accepted) accepted=$$1
	        if (client==1 && $$6=="4c4154450a" && !late) late=$$1
	        if (client==3 && $$6=="42414421") malformed=$$1
	        if (client==4 && $$6=="4e45570a") fresh=$$1
	        next
	    }
	    $$2==18180 {
	        client=ordinal[$$3]
	        if (!client || (client==1 && late)) bad=1
	        if (client==2 && $$6=="4f4e450a") echo_one=$$1
	        else if (client==4 && $$6=="4e45570a") echo_new=$$1
	        else if ($$6!="") bad=1
	        if (client==2 && $$4==17) closed=$$1
	        if (client==3 && $$4==20) reset=$$1
	        if (client==4 && $$4==17) finished=$$1
	        next
	    }
	    {bad=1}
	    END {
	        before=paused>0 && paused<first && first<echo_one && echo_one<closed
	        reuse=closed<accepted && accepted<late && late<malformed && malformed<reset
	        after=reset<fresh && fresh<echo_new && echo_new<finished
	        exit bad || connections!=4 || !before || !reuse || !after
	    }' "$$summary"
endef

.PHONY: verify replay
verify:
	@grep -aFq 'Network listener supervisor has no device' listener.log
	grep -aFq 'Network listener reused slot and denied stale handle' listener.log
	grep -aFq 'Network listener verified both accounts and two closes' listener.log
	grep -aFq 'Network listener device released' listener.log
	grep -aFq 'Cathedral kernel: initial program stopped: Returned(0)' listener.log
	capture=listener.pcap
	inspect="$$NETWORK/build/inspect/inspect"
	summary=listener/segments.tsv
	$(check_connections)
	timeout 10 tshark -r "$$capture" -o tcp.check_checksum:TRUE -Y tcp -Tfields -e frame.number -e tcp.srcport -e tcp.dstport -e tcp.flags -e tcp.checksum.status -e tcp.payload </dev/null |
	    while IFS=$$'\t' read -r packet source destination flags checksum payload; do
	        test "$$checksum" = 1
	        printf '%s\t%s\t%s\t%d\t2\t%s\n' "$$packet" "$$source" "$$destination" "$$flags" "$$payload"
	    done >listener/tshark.tsv
	tail -n +2 "$$summary" | cmp - listener/tshark.tsv
	echo 'PASS: four Linux clients, stale connection, reused slot, reset, two FIN exchanges'

replay:
	@inspect=build/inspect/inspect
	for family in 4 6; do
	    capture="examples/listening/ipv$$family.pcap"
	    summary="build/listener-$$family.tsv"
	    $(check_connections)
	done
