# Invoke from the repository root. Run the live target as an ordinary
# Linux user with a fresh user + network namespace and /dev/net/tun.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
.DEFAULT_GOAL := replay
.PHONY: run replay verify
OMEGA ?= omega
IP_VERSION ?= 4
STATION ?= build/tcp-idle/tcp_linux
INSPECT ?= build/inspect/inspect

run:
	timeout 300 "$(OMEGA)" build --build-dir build/tcp-idle tests/tcp_linux/build.omg </dev/null
	$(MAKE) --no-print-directory -f tests/tcp_linux/idle.mk live

.PHONY: live
live:
	@export SOCAT="$${SOCAT:-socat}" DUMPCAP="$${DUMPCAP:-dumpcap}"
	for tool in "$$SOCAT" "$$DUMPCAP" tshark ip unshare; do command -v "$$tool" >/dev/null; done
	case "$(IP_VERSION)" in 4|6) ;; *) exit 2;; esac
	test -x "$(STATION)"
	export binary="$$(realpath "$(STATION)")" family="$(IP_VERSION)"
	export parent="$$(readlink /proc/self/ns/net)"
	export evidence="$$(mktemp -d "$$PWD/build/tcp-idle/peer-$$family.XXXXXXXX")"
	printf 'Peer evidence in %s\n' "$$evidence"
	timeout 25 unshare --user --map-root-user --net bash <<'LAB'
	set -euo pipefail
	cd "$$evidence"
	namespace=$$(readlink /proc/self/ns/net)
	test -n "$$namespace" && test -n "$$parent" && test "$$namespace" != "$$parent" || exit 1
	links=$$(ip -o link show | awk '{print $$2}')
	routes=$$(ip -4 route show)
	routes6=$$(ip -6 route show)
	test "$$links" = lo:
	test -z "$$routes" && test -z "$$routes6" || exit 1
	ip link set lo up
	case "$$family" in
	    4) mode=--idle; address=192.0.2.2/24; bind=192.0.2.2;;
	    6) mode=--idle6; address=2001:db8:1::2/64; bind='[2001:db8:1::2]';;
	    *) exit 1;;
	esac
	"$$binary" "$$mode" </dev/null >station.log 2>&1 &
	station=$$!
	cleanup() {
	    jobs -pr >tasks.log
	    while read -r child; do kill "$$child" 2>/dev/null || true; done <tasks.log
	    wait || true
	    tail -n10 station.log
	}
	trap cleanup EXIT
	until ip link show omega-lab >/dev/null 2>&1; do kill -0 "$$station"; sleep .01; done
	ip link set dev omega-lab addrgenmode none
	ip link set dev omega-lab address 02:00:00:00:00:02 up
	if test "$$family" = 4; then
	    ip -4 addr add "$$address" dev omega-lab
	else
	    ip -6 addr add "$$address" dev omega-lab nodad
	fi
	isolated() {
	    local devices routes routes6
	    devices=$$(ip -o link show | awk '{print $$2}')
	    routes=$$(ip -4 route show)
	    routes6=$$(ip -6 route show)
	    test "$$devices" = $$'lo:\nomega-lab:'
	    if test "$$family" = 4; then
	        test -z "$$routes6"
	        [[ "$$routes" = "192.0.2.0/24 dev omega-lab proto kernel scope link src 192.0.2.2"* && "$$routes" != *$$'\n'* ]]
	    else
	        test -z "$$routes"
	        [[ "$$routes6" = "2001:db8:1::/64 dev omega-lab proto kernel"* && "$$routes6" != *$$'\n'* ]]
	    fi
	}
	isolated
	LD_LIBRARY_PATH="$${DUMP_LIB:-}" "$$DUMPCAP" -q -c 256 -i omega-lab -s 1514 -F pcap -w idle.pcap </dev/null >dump.log 2>&1 &
	capture=$$!
	until grep -q '^File:' dump.log; do kill -0 "$$capture"; sleep .02; done
	for port in 18181 18182 18183; do
	    "$$SOCAT" -T14 "TCP$$family-LISTEN:$$port,bind=$$bind,reuseaddr" 'EXEC:/bin/dd bs=1 count=4 status=none' </dev/null >"peer-$$port.log" 2>&1 &
	    peers[$$port]=$$!
	done
	isolated
	until grep -q '^Two exact replies' station.log; do
	    kill -0 "$$station"
	    kill -0 "$$capture"
	    sleep .02
	done
	isolated
	# Drain the final capture batch before signaling dumpcap.
	sleep .4
	kill -INT "$$capture"
	wait "$$capture"
	wait "$${peers[18181]}"
	wait "$${peers[18182]}"
	kill -0 "$${peers[18183]}"
	wait "$$station"
	grep -Eq '[0-9]+/0 \(pcap:0/dumpcap:0' dump.log
	LAB

	$(MAKE) --no-print-directory -f tests/tcp_linux/idle.mk verify CAPTURE="$$evidence/idle.pcap" IP_VERSION="$$family"

replay:
	@for family in 4 6; do
	    $(MAKE) --no-print-directory -f tests/tcp_linux/idle.mk verify \
	        IP_VERSION="$$family" CAPTURE="tests/tcp_linux/idle-$$family.pcap" REPLAY=1
	done

verify:
	@case "$(IP_VERSION)" in
	    4) client=192.0.2.1; server=192.0.2.2;;
	    6) client=2001:db8:1::1; server=2001:db8:1::2;;
	    *) exit 2;;
	esac
	file="$(CAPTURE)"
	test -s "$$file" && test -x "$(INSPECT)" || exit 1
	rows="build/tcp-idle-$(IP_VERSION).tsv"
	inspect() { timeout 10 "$(INSPECT)" "$$file" "$$@" </dev/null; }
	src=ipv$(IP_VERSION).src
	dst=ipv$(IP_VERSION).dst
	inspect --tsv frame.number --where "udp || (tcp && !(($$src==$$client && $$dst==$$server) || ($$src==$$server && $$dst==$$client)))" >"$$rows.other"
	test "$$(wc -l <"$$rows.other")" = 1
	inspect --tsv frame.time_epoch,tcp.src_port,tcp.dst_port,tcp.seq,tcp.ack,tcp.flags,tcp.checksum_status,tcp.payload --where tcp >"$$rows"
	awk -f tests/tcp_linux/idle.awk "$$rows"
	if test "$(REPLAY)" != 1; then
	    timeout 10 tshark -nr "$$file" -o tcp.check_checksum:TRUE -o tcp.relative_sequence_numbers:FALSE -Y tcp -Tfields \
	        -e frame.number -e frame.time_epoch -e tcp.srcport -e tcp.dstport -e tcp.seq_raw -e tcp.ack_raw \
	        -e tcp.flags -e tcp.checksum.status -e tcp.payload -e tcp.analysis.keep_alive -e tcp.analysis.keep_alive_ack \
	        >"$$rows.wireshark"
	    awk -F '\t' 'BEGIN{
	            OFS=FS
	            flags["0x0002"]=2; flags["0x0012"]=18; flags["0x0010"]=16
	            flags["0x0011"]=17; flags["0x0018"]=24; flags["0x0019"]=25
	        }
	        $$8!=1 || !($$7 in flags) {exit 1}
	        {print $$1,$$2,$$3,$$4,$$5,$$6,flags[$$7],2,$$9}
	    ' "$$rows.wireshark" >"$$rows.peer"
	    tail -n+2 "$$rows" | cmp - "$$rows.peer"
	    awk -F '\t' '{probes+=$$10; replies+=$$11} END {print "TShark keepalive annotations",probes,replies}' "$$rows.wireshark"
	fi
