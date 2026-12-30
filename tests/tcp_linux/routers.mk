# Invoke from the Network root. The live lab requires a fresh namespace.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
.DEFAULT_GOAL := replay
OMEGA ?= omega
.PHONY: run replay handover silent

include tests/tcp_linux/handover.mk

define verify
	set -euo pipefail
	fields=eth.src,eth.dst,icmp.type,ndp.ra.lifetime,icmp.checksum_status,udp.src_port,udp.dst_port,udp.checksum_status,udp.payload
	timeout 10 "$$inspect" "$$file" --tsv "$$fields" --where 'udp || icmp.type==134 || icmp.type==135 || icmp.type==136' </dev/null >"$$summary"
	awk -F '\t' -v profile="$$profile" '
	    BEGIN {
	        station=2199023255553; first=station+1; second=station+2
	        payload[1]="6f6e650a"; payload[2]="74776f0a"; payload[3]="656e640a"
	    }
	    NR==1 {next}
	    $$4!="" && $$6!=2 {bad=1}
	    $$4==134 {
	        if ($$2==first && $$5==1800 && !primary) primary=$$1
	        if ($$2==second && $$5==1800 && !backup) backup=$$1
	        if ($$2==station+3 && $$5==1800 && !unknown) unknown=$$1
	        if ($$2==first && $$5==0 && !withdraw) withdraw=$$1
	        if ($$2==second && $$5==0 && !unavailable) unavailable=$$1
	        if ($$2==first && $$5==2000 && !restore) restore=$$1
	    }
	    $$4==135 && $$2==station && $$3==56298414538753 && !probe {probe=$$1}
	    $$4==136 && $$3==station {neighbor[$$2]=$$1}
	    $$7!="" {
	        packet=++datagrams
	        exchange=int((packet+1)/2)
	        router=(exchange==2 ? second : first)
	        if ($$9!=2 || $$10!=payload[exchange]) bad=1
	        if (packet%2) {
	            if ($$2!=station || $$3!=router || $$7!=48180 || $$8!=18180) bad=1
	            confirmed[exchange]=neighbor[router]
	            sent[exchange]=$$1
	        } else {
	            if ($$2!=router || $$3!=station || $$7!=18180 || $$8!=48180) bad=1
	            received[exchange]=$$1
	        }
	    }
	    END {
	        if (profile=="silent" || profile=="neither") exit bad || datagrams || !primary || !backup || !probe || withdraw || unavailable || restore
	        if (profile=="lost") exit bad || datagrams || !primary || !backup || !probe || !withdraw || !unavailable || restore
	        if (profile=="tcp") exit bad || datagrams || !primary || !backup || !probe || !withdraw || !restore || unavailable
	        if (profile=="refused") exit bad || datagrams || !primary || !unknown || backup || !probe
	        chosen=primary>0 && primary<probe && probe<confirmed[1] && backup>0 && backup<confirmed[1]
	        switched=received[1]<withdraw && withdraw<confirmed[2]
	        recovered=received[2]<unavailable && unavailable<restore && restore<confirmed[3]
	        for (exchange=1;exchange<=3;exchange++) {
	            if (!(confirmed[exchange]<sent[exchange] && sent[exchange]<received[exchange])) bad=1
	        }
	        exit bad || datagrams!=6 || !chosen || !switched || !recovered
	    }
	' "$$summary"
endef

run handover silent:
	@export DNSMASQ="$${DNSMASQ:-dnsmasq}" SOCAT="$${SOCAT:-socat}" DUMPCAP="$${DUMPCAP:-dumpcap}"
	for tool in "$$DNSMASQ" "$$SOCAT" "$$DUMPCAP" tshark ip unshare; do command -v "$$tool" >/dev/null; done
	test -x build/inspect/inspect
	timeout 240 "$(OMEGA)" build --build-dir build/routers tests/tcp_linux/build.omg </dev/null
	set -euo pipefail
	export LC_ALL=C
	profiles=(live refused)
	if test "$@" != run; then
	    profiles=(tcp lost)
	    if test "$@" = silent; then profiles=(silent neither); fi
	    export IP6TABLES="$${IP6TABLES:-ip6tables}"
	    command -v "$$IP6TABLES" >/dev/null
	    test -x /bin/dd
	fi
	for profile in "$${profiles[@]}"; do
	export profile
	PARENT=$$(readlink /proc/self/ns/net)
	export PARENT
	LABDIR=$$(mktemp -d "$$PWD/build/routers/run.XXXXXXXX")
	export LABDIR
	echo "$$LABDIR"
	export STATION="$$PWD/build/routers/tcp_linux"
	timeout 60 unshare --user --map-root-user --net bash <<'LAB'
	set -euo pipefail
	cd "$$LABDIR"
	namespace=$$(readlink /proc/self/ns/net)
	test -n "$$namespace" && test -n "$$PARENT" && test "$$namespace" != "$$PARENT" || exit 1
	links=$$(ip -o link show | awk '{print $$2}')
	routes=$$(ip -4 route show)
	routes6=$$(ip -6 route show)
	test "$$links" = lo:
	test -z "$$routes" && test -z "$$routes6" || exit 1
	ip link set lo up
	ip -6 addr add 2001:db8:2::2/128 dev lo nodad
	entry=--routers
	if test "$$profile" = tcp || test "$$profile" = lost; then entry=--handover; fi
	if test "$$profile" = silent || test "$$profile" = neither; then entry=--silent; fi
	"$$STATION" "$$entry" </dev/null >station.log 2>&1 &
	station=$$!
	cleanup() {
	    jobs -pr >tasks.log
	    while read -r child; do kill "$$child" 2>/dev/null || true; done <tasks.log
	    wait || true
	    tail -n10 station.log
	}
	trap cleanup EXIT
	until ip link show omega-lab >/dev/null 2>&1; do
	    kill -0 "$$station"
	    sleep .02
	done
	ip link set dev omega-lab addrgenmode none
	ip link set dev omega-lab address 02:00:00:00:00:09 up
	for side in 2 3; do
	    device="router$$side"
	    suffix=$$side
	    if test "$$profile" = refused && test "$$side" = 3; then suffix=4; fi
	    ip link add link omega-lab name "$$device" address "02:00:00:00:00:0$$suffix" type macvlan mode private
	    ip link set dev "$$device" addrgenmode none
	    ip link set dev "$$device" up
	    ip -6 addr add "fe80::$$side/64" dev "$$device" nodad
	    ip -6 addr add "2001:db8:1::$$side/64" dev "$$device" nodad
	done
	peer() {
	    ip -6 route replace 2001:db8:1::1/128 dev "router$$1" src 2001:db8:2::2
	}
	peer 2
	ip -o link |awk '{print $$2}' >links.log
	ip -6 route show |awk '{print $$1,$$2,$$3}' |sort >routes.log

	isolated() {
	    local actual routes routes6
	    actual=$$(ip -o link show | awk '{print $$2}' | xargs)
	    test "$$actual" = 'lo: omega-lab: router2@omega-lab: router3@omega-lab:'
	    routes=$$(ip -4 route show)
	    test -z "$$routes"
	    routes6=$$(ip -6 route show |awk '{print $$1,$$2,$$3}' | sort)
	    test "$$routes6" = "$$(printf '%s\n' "2001:db8:1::1 dev router$$1" '2001:db8:1::/64 dev router2' '2001:db8:1::/64 dev router3' '2001:db8:2::2 dev lo' 'fe80::/64 dev router2' 'fe80::/64 dev router3' |sort)"
	}
	isolated 2
	LD_LIBRARY_PATH="$${DUMP_LIB:-$${LD_LIBRARY_PATH:-}}" "$$DUMPCAP" -q -c 512 -i omega-lab -s 1514 -F pcap -w routers.pcap </dev/null >dump.log 2>&1 &
	capture=$$!
	until test -s dump.log && grep -q '^File:' dump.log; do kill -0 "$$capture"; sleep .02; done
	echo_once() {
	    "$$SOCAT" -T4 'UDP6-RECVFROM:18180,bind=[2001:db8:2::2],reuseaddr' EXEC:/bin/cat </dev/null >>echo.log 2>&1 &
	    echo_pid=$$!
	}
	if test "$$profile" = live; then echo_once; fi
	if test "$$entry" != --routers; then
	    export XTABLES_LOCKFILE="$$PWD/xtables.lock"
	    if test "$$entry" = --handover; then
	        "$$IP6TABLES" -A INPUT -i router3 -s 2001:db8:1::1 -d 2001:db8:2::2 -p tcp --sport 48181 --dport 18181 \
	            -m length --length 64 -m statistic --mode nth --every 100 --packet 0 -j DROP
	    fi
	    "$$SOCAT" -T40 'TCP6-LISTEN:18181,bind=[2001:db8:2::2],reuseaddr' 'EXEC:/bin/dd bs=1 count=12 status=none' </dev/null >echo.log 2>&1 &
	    echo_pid=$$!
	fi
	advertise() {
	    local nic="router$$1"
	    LD_LIBRARY_PATH="$${DNS_LIB:-$${LD_LIBRARY_PATH:-}}" "$$DNSMASQ" --conf-file=/dev/null --no-daemon --log-dhcp --no-hosts --no-resolv --port=0 \
	        --interface="$$nic" --bind-interfaces --except-interface=lo --dhcp-leasefile="$$PWD/$$nic.leases" \
	        --enable-ra --dhcp-range="2001:db8:1::,ra-only,64,1h" --ra-param="$$nic,60,$$2" --pid-file= --log-facility=- >"$$nic-$$2.log" 2>&1 &
	    server_pid=$$!
	}
	advertise 2 1800
	primary=$$server_pid
	advertise 3 1800
	secondary=$$server_pid
	await_event() {
	    until grep -qF "$$1" station.log; do
	        for task in "$$station" "$$primary" "$$secondary" "$$capture"; do kill -0 "$$task"; done
	        sleep .02
	    done
	}
	if test "$$profile" = refused; then
	    await_event 'No approved router pair'
	    expected=40
	elif test "$$entry" = --silent; then
	    await_event 'Primary echoed one'
	    isolated 2
	    silence() {
	        "$$IP6TABLES" "$$1" INPUT -i "router$$2" -s 2001:db8:1::1 -p ipv6-icmp --icmpv6-type 135 -j DROP
	        "$$IP6TABLES" "$$1" INPUT -i "router$$2" -s 2001:db8:1::1 -d 2001:db8:2::2 -p tcp --sport 48181 --dport 18181 -j DROP
	    }
	    silence -A 2
	    if test "$$profile" = neither; then silence -A 3; fi
	    peer 3
	    isolated 3
	    if test "$$profile" = neither; then
	        await_event 'Both neighbors failed, four bytes released'
	        "$$IP6TABLES" -nvxL INPUT >drops.log
	        expected=61
	    else
	        await_event 'Secondary echoed two'
	        "$$IP6TABLES" -nvxL INPUT >drops.log
	        silence -D 2
	        peer 2
	        isolated 2
	        await_event 'One socket closed with 12 bytes each way and two four-byte retries'
	        wait "$$echo_pid"
	        expected=0
	    fi
	else
	    await_event 'Primary echoed one'
	    if test "$$profile" = live; then wait "$$echo_pid"; fi
	    kill "$$primary"
	    wait "$$primary"
	    peer 3
	    isolated 3
	    if test "$$profile" = live; then echo_once; fi
	    advertise 2 0
	    primary=$$server_pid
	    await_event 'Secondary echoed two'
	    if test "$$profile" = live; then wait "$$echo_pid"; fi
	    if test "$$profile" != tcp; then
	        kill "$$secondary"
	        wait "$$secondary"
	        isolated 3
	        advertise 3 0
	        secondary=$$server_pid
	    fi
	    if test "$$profile" = lost; then
	        await_event 'Unreachable after eight bytes each way, four queued bytes released'
	        expected=60
	    else
	        if test "$$profile" = live; then await_event 'No route, no datagram'; fi
	        kill "$$primary"
	        wait "$$primary"
	        peer 2
	        isolated 2
	        if test "$$profile" = live; then echo_once; fi
	        advertise 2 2000
	        primary=$$server_pid
	        if test "$$profile" = live; then
	            await_event 'Restored primary echoed end'
	        else
	            await_event 'One socket closed with 12 bytes each way and one four-byte retry'
	        fi
	        wait "$$echo_pid"
	        expected=0
	    fi
	fi
	if test "$$entry" = --handover; then "$$IP6TABLES" -nvxL INPUT >drops.log; fi
	sleep .3
	kill -INT "$$capture"
	wait "$$capture"
	result=0
	wait "$$station" || result=$$?
	test "$$result" = "$$expected"
	grep -Eq "[0-9]+/0 \\(pcap:0/dumpcap:0" dump.log
	LAB
	inspect=build/inspect/inspect
	file="$$LABDIR/routers.pcap"
	summary="$$LABDIR/inspect.tsv"
	$(verify)
	if test "$$profile" != live && test "$$profile" != refused; then
	    $(verify_tcp)
	    $(compare_tcp)
	fi
	timeout 10 tshark -r "$$file" -o udp.check_checksum:TRUE -Y 'udp || icmpv6.type in {134,135,136}' -Tfields \
	    -e frame.number -e eth.src -e eth.dst -e icmpv6.type -e icmpv6.nd.ra.router_lifetime -e icmpv6.checksum.status \
	    -e udp.srcport -e udp.dstport -e udp.checksum.status -e udp.payload </dev/null |
	    awk -F '\t' '
	        function mac(value, digit_index, number) {
	            gsub(/:/,"",value)
	            if (length(value)!=12 || value ~ /[^0-9a-f]/) exit 1
	            for (digit_index=1;digit_index<=12;digit_index++) number=number*16+index("0123456789abcdef",substr(value,digit_index,1))-1
	            return sprintf("%.0f",number)
	        }
	        BEGIN {OFS="\t"}
	        {
	            if (($$6!="" && $$6!=1) || ($$9!="" && $$9!=1)) exit 1
	            print $$1,mac($$2),mac($$3),$$4,$$5,($$6==1 ? 2 : ""),$$7,$$8,($$9==1 ? 2 : ""),$$10
	        }
	    ' >"$$LABDIR/tshark.tsv"
	tail -n +2 "$$summary" | cmp - "$$LABDIR/tshark.tsv"
	timeout 10 tshark -r "$$file" -Y '(tcp || udp) && !((ipv6.src == 2001:db8:1::1 && ipv6.dst == 2001:db8:2::2) || (ipv6.src == 2001:db8:2::2 && ipv6.dst == 2001:db8:1::1))' \
	    -Tfields -e frame.number </dev/null >"$$LABDIR/unexpected.tsv"
	test ! -s "$$LABDIR/unexpected.tsv"
	echo "PASS: router profile $$profile"
	done

replay:
	@inspect=build/inspect/inspect
	for profile in live refused tcp lost silent neither; do
	    file="tests/tcp_linux/routers-$$profile.pcap"
	    summary="build/routers-$$profile.tsv"
	    $(verify)
	    if test "$$profile" != live && test "$$profile" != refused; then
	        $(verify_tcp)
	    fi
	done
