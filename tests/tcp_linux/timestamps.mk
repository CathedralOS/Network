# Invoke from the repository root. Run the live target as an ordinary
# Linux user with a fresh user + network namespace and /dev/net/tun.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
.DEFAULT_GOAL := replay
.PHONY: run replay verify compare build-station
OMEGA ?= omega
PROFILE ?= timestamps
IP_VERSION ?= 4
STATION ?= build/tcp-time/tcp_linux
INSPECT ?= build/inspect/inspect
include tests/tcp_linux/tap.mk

build-station:
	timeout 300 "$(OMEGA)" build --build-dir build/tcp-time tests/tcp_linux/build.omg </dev/null

run: build-station
	$(MAKE) --no-print-directory -f tests/tcp_linux/timestamps.mk live

compare: build-station
	@for profile in timestamps repair reorder tail wide probe fallback duplicate dsack; do
	    for family in 4 6; do
	        $(MAKE) --no-print-directory -f tests/tcp_linux/timestamps.mk live PROFILE="$$profile" IP_VERSION="$$family"
	    done
	done

.PHONY: live
live:
	@export SOCAT="$${SOCAT:-socat}" DUMPCAP="$${DUMPCAP:-dumpcap}"
	for tool in "$$SOCAT" "$$DUMPCAP" tshark ip unshare; do command -v "$$tool" >/dev/null; done
	export IP6TABLES="$${IP6TABLES:-ip6tables}"
	case "$(IP_VERSION)" in
	    4) command -v iptables >/dev/null;;
	    6) command -v "$$IP6TABLES" >/dev/null;;
	    *) exit 2;;
	esac
	test -x "$(STATION)"
	export profile="$(PROFILE)"
	case "$$profile" in timestamps|repair|reorder|tail|wide|probe|fallback|duplicate|dsack) ;; *) exit 2;; esac
	export binary="$$(realpath "$(STATION)")" family="$(IP_VERSION)"
	export parent="$$(readlink /proc/self/ns/net)"
	export evidence="$$(mktemp -d "$$PWD/build/tcp-time/peer-$$family.XXXXXXXX")"
	printf 'Peer evidence in %s\n' "$$evidence"
	timeout 25 unshare --user --map-root-user --net --pid --fork --kill-child bash <<'LAB'
	$(call isolated_tap,$${profile},timed)
	test "$$(cat /proc/sys/net/ipv4/tcp_timestamps)" != 0
	test "$$(cat /proc/sys/net/ipv4/tcp_sack)" != 0
	export XTABLES_LOCKFILE="$$PWD/xtables.lock"
	if test "$$family" = 4; then
	    firewall=iptables; length=576; source=192.0.2.1; peer=192.0.2.2; destination=192.0.2.1
	else
	    firewall="$$IP6TABLES"; length=596; source=2001:db8:1::1; peer=2001:db8:1::2; destination='[2001:db8:1::1]'
	fi
	request_size=1313
	if test "$$profile" = wide; then request_size=4096; fi
	case "$$profile" in
	    tail|probe|fallback|duplicate) length=$$((length - 524 + 265));;
	esac
	case "$$profile" in
	    reorder|duplicate|dsack) drops=0;;
	    fallback) drops=2;;
	    *) drops=1;;
	esac
	# Each rule drops the first eligible segment reaching it. In
	# fallback the second rule also drops the one tail probe.
	for ((rule=0;rule<drops;rule++)); do
	    "$$firewall" -A INPUT -i omega-lab -s "$$source" -d "$$peer" -p tcp --sport 49161 --dport 18181 \
	        -m length --length "$$length" -m statistic --mode nth --every 1000 --packet 0 -j DROP
	done
	reply="EXEC:/bin/dd bs=$$request_size count=1 iflag=fullblock status=none"
	dsack_received() {
	    awk '$$1=="TcpExt:" && !field { for (column=2;column<=NF;column++) if ($$column=="TCPDSACKRecv") field=column; next }
	         $$1=="TcpExt:" && field { print $$field; found=1; exit }
	         END { exit !found }' /proc/net/netstat
	}
	if test "$$profile" = dsack; then
	    # The SYN ACK is acknowledged with data. Pass two pure ACKs
	    # of the Linux echo and drop the third once, after TAP capture.
	    # Do not drop the longer ACK containing the duplicate SACK.
	    before=$$(dsack_received)
	    length=$$((length - 524))
	    drops=1
	    ack=(-i omega-lab -s "$$source" -d "$$peer" -p tcp --sport 49161 --dport 18181 --tcp-flags ALL ACK \
	         -m length --length "$$length" -m statistic --mode nth --every 1000 --packet 0)
	    "$$firewall" -A INPUT "$${ack[@]}" -j ACCEPT
	    "$$firewall" -A INPUT "$${ack[@]}" -j ACCEPT
	    "$$firewall" -A INPUT "$${ack[@]}" -j DROP
	    reply="SYSTEM:/bin/dd bs=1313 count=1 iflag=fullblock status=none && sleep .8"
	elif test "$$profile" = duplicate; then
	    test "$$(cat /proc/sys/net/ipv4/tcp_dsack)" != 0
	    # Leave room for a duplicate ACK before sending the echo.
	    reply="SYSTEM:sleep .7; exec /bin/dd bs=1313 count=1 iflag=fullblock status=none"
	fi
	"$$SOCAT" -T14 "TCP$$family-LISTEN:18181,bind=$$bind,reuseaddr" "$$reply" </dev/null >server.log 2>&1 &
	server=$$!
	until grep -q '^Linux may connect' station.log; do kill -0 "$$station"; sleep .02; done
	isolated
	{ printf '\005'; head -c1311 /dev/zero; printf '\006'; } >request
	"$$SOCAT" -T14 -t5 - "TCP$$family:$$destination:49162,bind=$$bind,sourceport=18182" <request >reply 2>client.log &
	client=$$!
	while kill -0 "$$client" 2>/dev/null; do
	    kill -0 "$$station"
	    kill -0 "$$capture"
	    sleep .02
	done
	wait "$$client"
	cmp request reply
	until grep -q '^Two timestamp echoes' station.log; do
	    kill -0 "$$station"
	    kill -0 "$$capture"
	    sleep .02
	done
	isolated
	sleep .4
	kill -INT "$$capture"
	wait "$$capture"
	wait "$$server"
	wait "$$station"
	cat station.time
	if test "$$profile" = dsack; then
	    after=$$(dsack_received)
	    printf 'Linux TCPDSACKRecv %s -> %s\n' "$$before" "$$after" | tee linux.log
	    test "$$after" -eq "$$((before+1))"
	fi
	grep -Eq '[0-9]+/0 \(pcap:0/dumpcap:0' dump.log
	"$$firewall" -nvxL INPUT >drops.log
	awk -v size="$$length" -v drops="$$drops" '$$3=="DROP" {count++;if($$1!=1 || $$2!=size) bad=1} END {exit bad || count!=drops}' drops.log
	LAB
	$(MAKE) --no-print-directory -f tests/tcp_linux/timestamps.mk verify CAPTURE="$$evidence/$$profile.pcap" PROFILE="$$profile" IP_VERSION="$$family"

replay:
	@$(MAKE) --no-print-directory -f tests/tcp_linux/timestamps.mk verify PROFILE=dsack \
	    IP_VERSION=6 CAPTURE=tests/tcp_linux/dsack-before-6.pcap REPLAY=1
	for profile in timestamps repair reorder tail wide probe fallback duplicate dsack; do
	    for family in 4 6; do
	        $(MAKE) --no-print-directory -f tests/tcp_linux/timestamps.mk verify PROFILE="$$profile" \
	            IP_VERSION="$$family" CAPTURE="tests/tcp_linux/$$profile-$$family.pcap" REPLAY=1
	    done
	done

verify:
	@case "$(IP_VERSION)" in
	    4) guest=192.0.2.1; peer=192.0.2.2;;
	    6) guest=2001:db8:1::1; peer=2001:db8:1::2;;
	    *) exit 2;;
	esac
	file="$(CAPTURE)"
	test -s "$$file" && test -x "$(INSPECT)" || exit 1
	rows="build/tcp-time-$(IP_VERSION).tsv"
	inspect() { timeout 10 "$(INSPECT)" "$$file" "$$@" </dev/null; }
	src=ipv$(IP_VERSION).src
	dst=ipv$(IP_VERSION).dst
	inspect --tsv frame.number --where "udp || (tcp && !(($$src==$$guest && $$dst==$$peer) || ($$src==$$peer && $$dst==$$guest)))" >"$$rows.other"
	test "$$(wc -l <"$$rows.other")" = 1
	inspect --tsv tcp.src_port,tcp.dst_port,tcp.seq,tcp.ack,tcp.flags,tcp.checksum_status,tcp.header_length,tcp.options.timestamp,tcp.options.timestamp_echo,tcp.options.sack_left,tcp.payload,tcp.options.sack_right,frame.time_epoch --where tcp >"$$rows"
	awk -v profile="$(PROFILE)" -f tests/tcp_linux/timestamps.awk "$$rows"
	case "$(PROFILE)" in
	    probe|fallback|duplicate|dsack)
	        inspect --tcp --tsv tcp.options.sack.dsack_le,tcp.options.sack.dsack_re \
	            --where tcp.options.sack.dsack >"$$rows.dsack"
	        awk -F '\t' '($$2==18181 && $$11==1033 && $$13==1298) || ($$2==49161 && $$11!="" && $$13==$$5) {
	            print $$1 "\t" $$11 "\t" $$13
	        }' "$$rows" >"$$rows.edges"
	        tail -n+2 "$$rows.dsack" | cmp - "$$rows.edges";;
	esac
	if test "$(REPLAY)" != 1; then
	    timeout 10 tshark -nr "$$file" -o tcp.check_checksum:TRUE -o tcp.relative_sequence_numbers:FALSE -Y tcp -Tfields \
	        -e frame.number -e tcp.srcport -e tcp.dstport -e tcp.seq_raw -e tcp.ack_raw -e tcp.flags -e tcp.checksum.status \
	        -e tcp.hdr_len -e tcp.options.timestamp.tsval -e tcp.options.timestamp.tsecr -e tcp.options.sack_le -e tcp.payload -e tcp.options.sack_re -e frame.time_epoch >"$$rows.wireshark"
	    awk -F '\t' 'BEGIN{
	            OFS=FS
	            flags["0x0002"]=2; flags["0x0012"]=18; flags["0x0010"]=16
	            flags["0x0011"]=17; flags["0x0018"]=24; flags["0x0019"]=25
	        }
	        $$7!=1 || !($$6 in flags) {exit 1}
	        {print $$1,$$2,$$3,$$4,$$5,flags[$$6],2,$$8,$$9,$$10,$$11,$$12,$$13,$$14}
	    ' "$$rows.wireshark" >"$$rows.peer"
	    tail -n+2 "$$rows" | cmp - "$$rows.peer"
	fi
