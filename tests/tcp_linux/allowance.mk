# Run with an ordinary Linux account inside a fresh namespace.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
.DEFAULT_GOAL := replay
.PHONY: compare replay live verify
IP_VERSION ?= 4
STATION ?= build/tcp-time/tcp_linux
INSPECT ?= build/inspect/inspect
include tests/tcp_linux/tap.mk

compare:
	@$(MAKE) --no-print-directory -f tests/tcp_linux/timestamps.mk build-station
	for family in 4 6; do
	    $(MAKE) --no-print-directory -f tests/tcp_linux/allowance.mk live IP_VERSION="$$family"
	done

live:
	@export LC_ALL=C SOCAT="$${SOCAT:-socat}" DUMPCAP="$${DUMPCAP:-dumpcap}"
	for tool in "$$SOCAT" "$$DUMPCAP" tshark ip unshare; do command -v "$$tool" >/dev/null; done
	case "$(IP_VERSION)" in 4|6) ;; *) exit 2;; esac
	test -x "$(STATION)"
	export binary="$$(realpath "$(STATION)")" family="$(IP_VERSION)"
	export parent="$$(readlink /proc/self/ns/net)"
	export evidence="$$(mktemp -d "$$PWD/build/tcp-time/allowance-$$family.XXXXXXXX")"
	printf 'Peer evidence in %s\n' "$$evidence"
	timeout 42 unshare --user --map-root-user --net --pid --fork --kill-child bash <<'LAB'
	$(call isolated_tap,allowance,timed)
	peer() {
	    local port="$$1" expected="$$2" response="$$3" reply
	    printf '%s' "$$expected" >"expected-$$port"
	    reply="SYSTEM:/bin/dd bs=$${#expected} count=1 iflag=fullblock of=received-$$port status=none && printf $$response"
	    "$$SOCAT" -T32 "TCP$$family-LISTEN:$$port,bind=$$bind,reuseaddr" "$$reply" </dev/null >"server-$$port.log" 2>&1 &
	    servers+=("$$!")
	}
	servers=()
	peer 18181 abc ok
	peer 18182 defg 'done!'
	peer 18183 parallel granted
	isolated
	until grep -q '^Denied both suffixes' station.log; do
	    kill -0 "$$station"
	    kill -0 "$$capture"
	    sleep .01
	done
	for port in 18181 18182 18183; do cmp "expected-$$port" "received-$$port"; done
	isolated
	sleep .5
	kill -INT "$$capture"
	wait "$$capture"
	wait "$${servers[0]}"
	# A Linux peer still draining its socket can observe the explicit abort.
	wait "$${servers[1]}" || grep -q 'Connection reset by peer' server-18182.log
	wait "$${servers[2]}"
	wait "$$station"
	grep -Eq '[0-9]+/0 \(pcap:0/dumpcap:0' dump.log
	LAB
	$(MAKE) --no-print-directory -f tests/tcp_linux/allowance.mk verify CAPTURE="$$evidence/allowance.pcap" IP_VERSION="$$family"

replay:
	@for family in 4 6; do
	    $(MAKE) --no-print-directory -f tests/tcp_linux/allowance.mk verify IP_VERSION="$$family" \
	        CAPTURE="tests/tcp_linux/allowance-$$family.pcap" REPLAY=1
	done

verify:
	@case "$(IP_VERSION)" in
	    4) guest=192.0.2.1; peer=192.0.2.2;;
	    6) guest=2001:db8:1::1; peer=2001:db8:1::2;;
	    *) exit 2;;
	esac
	file="$(CAPTURE)"
	test -s "$$file" && test -x "$(INSPECT)" || exit 1
	rows="build/allowance-$(IP_VERSION).tsv"
	inspect() { timeout 45 "$(INSPECT)" "$$file" "$$@" </dev/null; }
	src=ipv$(IP_VERSION).src
	dst=ipv$(IP_VERSION).dst
	inspect --tsv frame.number --where "udp || (tcp && !(($$src==$$guest && $$dst==$$peer) || ($$src==$$peer && $$dst==$$guest)))" >"$$rows.other"
	test "$$(wc -l <"$$rows.other")" = 1
	inspect --tsv tcp.src_port,tcp.dst_port,tcp.flags,tcp.seq,tcp.ack,tcp.checksum_status,tcp.payload --where tcp >"$$rows"
	awk -v family="$(IP_VERSION)" -f tests/tcp_linux/allowance.awk "$$rows"
	if test "$(REPLAY)" != 1; then
	    timeout 30 tshark -nr "$$file" -o tcp.check_checksum:TRUE -o tcp.relative_sequence_numbers:FALSE -Y tcp -Tfields \
	        -e frame.number -e tcp.srcport -e tcp.dstport -e tcp.flags -e tcp.seq_raw -e tcp.ack_raw \
	        -e tcp.checksum.status -e tcp.payload >"$$rows.wireshark"
	    awk -F '\t' 'BEGIN{
	            OFS=FS
	            flags["0x0002"]=2; flags["0x0012"]=18; flags["0x0010"]=16
	            flags["0x0011"]=17; flags["0x0018"]=24; flags["0x0019"]=25; flags["0x0014"]=20
	        }
	        $$7!=1 || !($$4 in flags) {exit 1}
	        {print $$1,$$2,$$3,flags[$$4],$$5,$$6,2,$$8}
	    ' "$$rows.wireshark" >"$$rows.peer"
	    tail -n+2 "$$rows" | cmp - "$$rows.peer"
	fi
