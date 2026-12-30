# Run from the freshly built bundle directory. All interface changes and
# peers live inside the child namespace. No bridge or default route.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
.PHONY: run

run:
	@test -s esp/EFI/BOOT/BOOTX64.EFI
	test -s esp/EFI/CATHEDRAL/BUNDLE.BIN
	test -c /dev/net/tun
	parent_namespace=$$(readlink /proc/self/ns/net)
	export parent_namespace
	test -n "$$parent_namespace"
	for mode in stream pressure; do
	    mkdir "$$mode"
	    MODE="$$mode" unshare --user --map-root-user --net bash <<'NET'
	set -euo pipefail
	export LC_ALL=C XTABLES_LOCKFILE="$$PWD/xtables.lock"
	# Fail before configuring any interface, firewall rule or service.
	namespace=$$(readlink /proc/self/ns/net)
	test -n "$$namespace" && test "$$namespace" != "$$parent_namespace" || exit 1
	links=$$(ip -o link show | awk '{print $$2}')
	routes=$$(ip -4 route show)
	routes6=$$(ip -6 route show)
	test "$$links" = 'lo:'
	test -z "$$routes"
	test -z "$$routes6"
	ip link set lo up
	ip tuntap add dev guest-tap mode tap
	ip link set dev guest-tap addrgenmode none
	ip link set dev guest-tap address 52:55:0a:00:02:02 up
	ip addr add 10.0.2.2/24 dev guest-tap
	isolated() {
	    links=$$(ip -o link show | awk '{print $$2}' | xargs)
	    routes=$$(ip -4 route show | awk '{print $$1,$$2,$$3}')
	    routes6=$$(ip -6 route show)
	    test "$$links" = 'lo: guest-tap:'
	    test "$$routes" = '10.0.2.0/24 dev guest-tap'
	    test -z "$$routes6"
	}
	isolated
	ip -o link show >"$$MODE/links.log"
	ip -4 route show >"$$MODE/routes.log"
	if test "$$MODE" = pressure; then
	    # Drop one DNS reply and one slow TCP data packet before the TAP.
	    rule=(-o guest-tap -s 10.0.2.2 -d 10.0.2.15)
	    once=(-m statistic --mode nth --every 100 --packet 0 -j DROP)
	    iptables -A OUTPUT "$${rule[@]}" -p udp --sport 53 --dport 41674 "$${once[@]}"
	    iptables -A OUTPUT "$${rule[@]}" -p tcp --sport 18181 --dport 41811 -m length --length 576:1500 "$${once[@]}"
	fi
	make -C "$$MODE" --no-print-directory -f "$$NETWORK/examples/sharing/peer.mk" prepare
	sed 's/listen 127.0.0.1/listen 10.0.2.2/' "$$NETWORK/examples/sharing/nginx.conf" >"$$MODE/nginx.conf"
	LD_LIBRARY_PATH="$${DNS_LIB:-$${LD_LIBRARY_PATH:-}}" "$$DNSMASQ" \
	    --no-daemon --conf-file=/dev/null --no-hosts --no-resolv --log-queries --log-dhcp --no-ping \
	    --bind-interfaces --interface=guest-tap --except-interface=lo --dhcp-leasefile="$$PWD/$$MODE/leases" \
	    --dhcp-range=10.0.2.15,10.0.2.15,255.255.255.0,1h --dhcp-option=3,10.0.2.2 --dhcp-option=6,10.0.2.2 \
	    --address=/omega.invalid/10.0.2.2 --local-ttl=60 --log-facility=- --pid-file= >"$$MODE-dns.log" 2>&1 &
	dns=$$!
	trap 'kill "$$dns" 2>/dev/null || true' EXIT
	timeout 125 "$$NGINX_BIN" -g 'user root;' -p "$$PWD/$$MODE/" -e stderr -c "$$PWD/$$MODE/nginx.conf" >"$$MODE-http.log" 2>&1 &
	web=$$!
	trap 'kill "$$dns" "$$web" 2>/dev/null || true' EXIT
	for attempt in {1..50}; do
	    if test -s "$$MODE/nginx.pid" && grep -q started "$$MODE-dns.log"; then break; fi
	    sleep .1
	done
	kill -0 "$$dns" "$$web" || { cat "$$MODE-dns.log" "$$MODE-http.log"; exit 1; }
	test -s "$$MODE/nginx.pid"
	grep -q started "$$MODE-dns.log"
	isolated
	: >"$$MODE.log"
	timeout 110 "$$QEMU" -machine q35 -cpu Haswell -accel tcg -smp 1 -m 256 -bios "$$OVMF" \
	    -drive format=raw,snapshot=on,file=fat:esp \
	    -netdev tap,id=lab,ifname=guest-tap,script=no,downscript=no,vhost=off,vnet_hdr=off \
	    -device virtio-net-pci,netdev=lab,addr=19.0,disable-modern=on,disable-legacy=off,romfile=,mac=52:54:00:12:34:56 \
	    -object filter-dump,id=capture,netdev=lab,file="$$MODE.pcap" \
	    -monitor none -display none -serial file:"$$MODE.log" -no-reboot </dev/null >"$$MODE-qemu.log" 2>&1 &
	guest=$$!
	trap 'kill "$$dns" "$$web" "$$guest" 2>/dev/null || true' EXIT
	# Evict a real Linux cache entry mid-transfer. Subsequent server
	# packets now depend on a reply from the installed guest address.
	while kill -0 "$$guest" 2>/dev/null && ! grep -aq 'Network reader withholding first page credit' "$$MODE.log"; do
	    if grep -aq 'Cathedral kernel: user bundle exited' "$$MODE.log"; then break; fi
	    sleep .04
	done
	grep -aq 'Network reader withholding first page credit' "$$MODE.log"
	ip neigh show dev guest-tap >"$$MODE/neighbors.log"
	grep -Fq '10.0.2.15 lladdr 52:54:00:12:34:56' "$$MODE/neighbors.log"
	ip neigh del 10.0.2.15 dev guest-tap
	while kill -0 "$$guest" 2>/dev/null && ! grep -aq 'Cathedral kernel: user bundle exited' "$$MODE.log"; do sleep .2; done
	kill "$$guest" 2>/dev/null || true
	wait "$$guest" || true
	trap 'kill "$$dns" "$$web" 2>/dev/null || true' EXIT
	isolated
	if test "$$MODE" = pressure; then iptables -nvxL OUTPUT >"$$MODE/drops.log"; fi
	tail -18 "$$MODE.log"
	grep -aq 'Cathedral kernel: user bundle exited ok' "$$MODE.log"
	NET
	    MODE="$$mode" TRANSPORT=tap make -C "$$mode" --no-print-directory -f "$$NETWORK/examples/sharing/peer.mk" verify
	done
	echo 'PASS: two Linux TAP guests, ARP refresh, stalled reader, independent subscription and loss recovery'
