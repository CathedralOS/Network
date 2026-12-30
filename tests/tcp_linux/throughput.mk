# Exercise the same socket and data pattern on one private TAP per run.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
.DEFAULT_GOAL := replay
.PHONY: run compare replay live verify
PROFILE ?= mss-default
IP_VERSION ?= 4
STATION ?= build/tcp-time/tcp_linux
INSPECT ?= build/inspect/inspect
include tests/tcp_linux/tap.mk

run compare:
	@$(MAKE) --no-print-directory -f tests/tcp_linux/timestamps.mk build-station
	if test "$@" = run; then
	    $(MAKE) --no-print-directory -f tests/tcp_linux/throughput.mk live
	else
	    for profile in mss-default mss-route bulk-default bulk-route; do
	        for family in 4 6; do
	            $(MAKE) --no-print-directory -f tests/tcp_linux/throughput.mk live PROFILE="$$profile" IP_VERSION="$$family"
	        done
	    done
	fi

live:
	@export SOCAT="$${SOCAT:-socat}" DUMPCAP="$${DUMPCAP:-dumpcap}"
	for tool in "$$SOCAT" "$$DUMPCAP" tshark ip unshare; do command -v "$$tool" >/dev/null; done
	case "$(IP_VERSION)" in 4|6) ;; *) exit 2;; esac
	case "$(PROFILE)" in
	    mss-route|mss-default) blocks=1;;
	    bulk-route|bulk-default) blocks=256;;
	    *) exit 2;;
	esac
	test -x "$(STATION)"
	export blocks profile="$(PROFILE)" binary="$$(realpath "$(STATION)")" family="$(IP_VERSION)"
	export parent="$$(readlink /proc/self/ns/net)"
	export evidence="$$(mktemp -d "$$PWD/build/tcp-time/peer-$$family.XXXXXXXX")"
	printf 'Peer evidence in %s\n' "$$evidence"
	timeout 42 unshare --user --map-root-user --net --pid --fork --kill-child bash <<'LAB'
	$(call isolated_tap,$${profile},timed,32768)
	test "$$(cat /proc/sys/net/ipv4/tcp_timestamps)" != 0
	test "$$(cat /proc/sys/net/ipv4/tcp_sack)" != 0
	LC_ALL=C awk -v blocks="$$blocks" 'BEGIN{
	    for (position=0; position<4096; position++) body=body sprintf("%c",1+position%113)
	    for (block=0; block<blocks; block++) printf "%s",body
	}' >expected
	reply="SYSTEM:/bin/dd bs=4096 count=$$blocks iflag=fullblock of=received status=none && printf ok"
	"$$SOCAT" -T32 "TCP$$family-LISTEN:18183,bind=$$bind,reuseaddr" "$$reply" </dev/null >server.log 2>&1 &
	server=$$!
	isolated
	until grep -q '^Exact byte account' station.log; do
	    kill -0 "$$station"
	    kill -0 "$$capture"
	    sleep .01
	done
	cmp expected received
	isolated
	sleep .55
	kill -INT "$$capture"
	wait "$$capture"
	wait "$$server"
	wait "$$station"
	cat station.time
	grep -Eq '[0-9]+/0 \(pcap:0/dumpcap:0' dump.log
	LAB
	$(MAKE) --no-print-directory -f tests/tcp_linux/throughput.mk verify CAPTURE="$$evidence/$$profile.pcap" PROFILE="$$profile" IP_VERSION="$$family"

replay:
	@for profile in mss-default mss-route; do
	    for family in 4 6; do
	        $(MAKE) --no-print-directory -f tests/tcp_linux/throughput.mk verify PROFILE="$$profile" \
	            IP_VERSION="$$family" CAPTURE="tests/tcp_linux/$$profile-$$family.pcap" REPLAY=1
	    done
	done
	for profile in bulk-default bulk-route; do
	    for family in 4 6; do
	        capture="build/$$profile-$$family.pcap"
	        gzip -dc "tests/tcp_linux/$$profile-$$family.pcap.gz" >"$$capture"
	        $(MAKE) --no-print-directory -f tests/tcp_linux/throughput.mk verify PROFILE="$$profile" \
	            IP_VERSION="$$family" CAPTURE="$$capture" REPLAY=1
	    done
	done

verify:
	@case "$(IP_VERSION)" in
	    4) guest=192.0.2.1; peer=192.0.2.2;;
	    6) guest=2001:db8:1::1; peer=2001:db8:1::2;;
	    *) exit 2;;
	esac
	case "$(PROFILE)" in
	    mss-route|mss-default|bulk-route|bulk-default) ;;
	    pmtu)
	        if test "$(IP_VERSION)" = 4; then peer=198.51.100.2; else peer=2001:db8:2::2; fi;;
	    *) exit 2;;
	esac
	file="$(CAPTURE)"
	test -s "$$file" && test -x "$(INSPECT)" || exit 1
	rows="build/$(PROFILE)-$(IP_VERSION).tsv"
	inspect() { timeout 45 "$(INSPECT)" "$$file" "$$@" </dev/null; }
	src=ipv$(IP_VERSION).src
	dst=ipv$(IP_VERSION).dst
	inspect --tsv frame.number --where "udp || (tcp && !(($$src==$$guest && $$dst==$$peer) || ($$src==$$peer && $$dst==$$guest)))" >"$$rows.other"
	test "$$(wc -l <"$$rows.other")" = 1
	inspect --tsv tcp.src_port,tcp.dst_port,tcp.flags,tcp.seq,tcp.ack,tcp.header_length,tcp.options.mss,tcp.options.timestamp,tcp.checksum_status,tcp.payload,frame.time_epoch --where tcp >"$$rows"
	awk -v profile="$(PROFILE)" -v quote="$(QUOTE)" -v family="$(IP_VERSION)" -f tests/tcp_linux/throughput.awk "$$rows"
	if test "$(REPLAY)" != 1; then
	    timeout 30 tshark -nr "$$file" -o tcp.check_checksum:TRUE -o tcp.relative_sequence_numbers:FALSE -Y 'tcp && !icmp && !icmpv6' -Tfields \
	        -e frame.number -e tcp.srcport -e tcp.dstport -e tcp.flags -e tcp.seq_raw -e tcp.ack_raw -e tcp.hdr_len -e tcp.options.mss_val \
	        -e tcp.options.timestamp.tsval -e tcp.checksum.status -e tcp.payload -e frame.time_epoch >"$$rows.wireshark"
	    awk -F '\t' 'BEGIN{
	            OFS=FS
	            flags["0x0002"]=2; flags["0x0012"]=18; flags["0x0010"]=16
	            flags["0x0011"]=17; flags["0x0018"]=24; flags["0x0019"]=25
	        }
	        $$10!=1 || !($$4 in flags) {exit 1}
	        {print $$1,$$2,$$3,flags[$$4],$$5,$$6,$$7,$$8,$$9,2,$$11,$$12}
	    ' "$$rows.wireshark" >"$$rows.peer"
	    tail -n+2 "$$rows" | cmp - "$$rows.peer"
	fi
