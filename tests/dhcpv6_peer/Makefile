# Live RFC 8415 stateful DHCPv6 peer integration test:
# pure-Omega `clients/dhcpv6` <-> live `dnsmasq` over an isolated private IPv6 veth pair,
# independently verified by TShark (RFC 8200 UDP checksums, all 8 messages, IAADDR, DNS_SERVERS).
#
# Run from the repository root:
#   make -f tests/dhcpv6_peer/Makefile check
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
OMEGA ?= omega
DNSMASQ ?= /usr/sbin/dnsmasq
TSHARK ?= tshark
D := build/dhcpv6_peer
BIN := $(D)/dhcpv6_peer

.PHONY: check
check:
	mkdir -p $(D)
	timeout 120 $(OMEGA) --check --verify tests/dhcpv6_peer/build.omg </dev/null
	timeout 120 $(OMEGA) build --build-dir $(D) tests/dhcpv6_peer/build.omg </dev/null
	@echo "=== ELF dynamic libraries (must be 100% static pure-Omega) ==="
	ldd $(BIN) 2>&1 | tee $(D)/ldd.txt || true
	grep -q 'not a dynamic executable' $(D)/ldd.txt

	# Run live dnsmasq <-> pure-Omega DHCPv6 client inside an isolated private network namespace.
	rm -f $(D)/dhcpv6.pcap $(D)/dnsmasq.log $(D)/dnsmasq.leases
	runner="unshare --user --map-root-user --net"
	if [ "$$(id -u)" = "0" ]; then runner=""; fi
	timeout 30 $$runner bash -eu -o pipefail -c '
	  ip link set lo up
	  ip link add dh6-srv address 02:00:00:00:00:11 type veth peer name dh6-cli address 02:00:00:00:00:22
	  ip link set dev dh6-srv addrgenmode none
	  ip link set dev dh6-cli addrgenmode none
	  ip link set dh6-srv up
	  ip link set dh6-cli up
	  ip -6 addr add fe80::ff:fe00:11/64 dev dh6-srv nodad
	  ip -6 addr add fd00:db8::1/64 dev dh6-srv nodad
	  ip -6 addr add fe80::ff:fe00:22/64 dev dh6-cli nodad
	  ifindex=$$(ip -o link show dh6-cli | cut -d: -f1)
	  $(DNSMASQ) --no-daemon --conf-file=/dev/null --no-hosts --no-resolv --port=0 --pid-file= \
	    --log-facility=- --log-dhcp --leasefile-ro --dhcp-leasefile=/dev/null \
	    --bind-interfaces --interface=dh6-srv \
	    --dhcp-option=option6:dns-server,[fd00:db8::53] \
	    --dhcp-range=fd00:db8::100,fd00:db8::200,64,2m >$(D)/dnsmasq.log 2>&1 &
	  peer=$$!
	  trap "kill $$peer 2>/dev/null || true; wait $$peer 2>/dev/null || true" EXIT
	  for _ in $$(seq 1 40); do
	    grep -q "sockets bound exclusively to interface dh6-srv" $(D)/dnsmasq.log && break
	    kill -0 $$peer
	    sleep 0.05
	  done
	  timeout 15 $(BIN) "$$ifindex" fe80000000000000000000fffe000022 $(D)/dhcpv6.pcap </dev/null
	'

	@echo "=== dnsmasq live DHCPv6 server log evidence ==="
	grep -E 'DHCP(SOLICIT|ADVERTISE|REQUEST|REPLY|RENEW|RELEASE)' $(D)/dnsmasq.log
	grep -q 'DHCPADVERTISE(dh6-srv)' $(D)/dnsmasq.log
	grep -q 'DHCPREPLY(dh6-srv)' $(D)/dnsmasq.log
	grep -q 'DHCPRENEW(dh6-srv)' $(D)/dnsmasq.log
	grep -q 'DHCPRELEASE(dh6-srv)' $(D)/dnsmasq.log

	@echo "=== TShark independent verification of live DHCPv6 PCAP ==="
	$(TSHARK) -r $(D)/dhcpv6.pcap -o udp.check_checksum:TRUE -T fields \
	  -e frame.number -e udp.checksum.status -e dhcpv6.msgtype -e dhcpv6.iaaddr.ip -e dhcpv6.dns_server \
	  | tee $(D)/tshark.tsv
	# All 8 packets must have valid RFC 8200 IPv6 UDP checksums (status == 1).
	test "$$(wc -l < $(D)/tshark.tsv)" = 8
	test "$$(awk -F'\t' '$$2 == 1 { c++ } END { print c+0 }' $(D)/tshark.tsv)" = 8
	# Exact full lifecycle message sequence: Solicit(1), Advertise(2), Request(3), Reply(7), Renew(5), Reply(7), Release(8), Reply(7).
	seq=$$(cut -f3 $(D)/tshark.tsv | paste -sd,)
	echo "DHCPv6 message sequence: $$seq"
	test "$$seq" = "1,2,3,7,5,7,8,7"
	# Assigned IAADDR inside fd00:db8::100..200 and DNS_SERVERS == fd00:db8::53.
	awk -F'\t' 'NR==4 { if ($$4 !~ /^fd00:db8::(1[0-9a-f][0-9a-f]|200)$$/ || $$5 != "fd00:db8::53") exit 1 }' $(D)/tshark.tsv
	awk -F'\t' 'NR==6 { if ($$4 !~ /^fd00:db8::(1[0-9a-f][0-9a-f]|200)$$/ || $$5 != "fd00:db8::53") exit 1 }' $(D)/tshark.tsv

	# If tools/inspect is built, also verify Network's own DHCPv6 dissector agrees packet-for-packet with TShark.
	if [ -x build/inspect/inspect ]; then
	  build/inspect/inspect $(D)/dhcpv6.pcap --tunnels </dev/null >$(D)/inspect.jsonl
	  test "$$(grep -c '"kind":"dhcpv6"' $(D)/inspect.jsonl)" = 8
	  iseq=$$(jq -r 'select(.kind=="dhcpv6") | .msg_type' $(D)/inspect.jsonl | paste -sd,)
	  echo "inspect --tunnels DHCPv6 sequence: $$iseq"
	  test "$$iseq" = "$$seq"
	fi
	@echo "PURE-OMEGA DHCPv6 LIVE DNSMASQ PEER INTEROP + TSHARK VERIFICATION PASSED!"
