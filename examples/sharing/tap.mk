# Run from the freshly built bundle directory. All interface changes and
# peers live inside the child namespace. No bridge or default route.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
.PHONY: run

include $(NETWORK)/examples/listening/peer.mk
include $(NETWORK)/examples/streams/incoming/connect.mk
include $(NETWORK)/examples/streams/mqtt/broker.mk
include $(NETWORK)/examples/streams/sntp/chrony.mk
include $(NETWORK)/examples/streams/sntp/token/serial.mk
include $(NETWORK)/examples/streams/mqtt/avahi.mk
include $(NETWORK)/examples/resources/dns/peers.mk
include $(NETWORK)/examples/resources/gateway/origin.mk

run:
	@case "$${IP_VERSION:-4}" in
	    4) export IP_VERSION=4;;
	    6) export IP_VERSION=6;;
	    *) exit 1;;
	esac
	if test "$${ORIGIN_TLS:-0}" != 0; then
	    test "$${TAP_GUEST:-sharing}:$${SERVICE:-0}:$$ORIGIN_TLS" = resources:1:1
	fi
	if test "$${MDNS:-0}" != 0; then
	    test "$${TAP_GUEST:-sharing}:$${MQTT:-0}:$$MDNS" = streams:1:1
	    case "$${MDNS_CASE:-approved}" in approved|alternate) ;; *) exit 1;; esac
	fi
	test -s esp/EFI/BOOT/BOOTX64.EFI
	test -s esp/EFI/CATHEDRAL/BUNDLE.BIN
	test -c /dev/net/tun
	parent_namespace=$$(readlink /proc/self/ns/net)
	export parent_namespace
	test -n "$$parent_namespace"
	if test "$${CLOCK_TOKEN:-0}" != 0; then
	    test "$${TAP_GUEST:-sharing}:$${SNTP:-0}:$$CLOCK_TOKEN" = streams:1:1
	fi
	# The timed-out Linux peer can outlive its parent listener. Reap its
	# blocked descendants with a private PID namespace at the end of the run.
	processes=()
	if test "$${RESUME:-0}" != 0; then
	    test "$${TAP_GUEST:-sharing}:$${DOWNLOAD:-0}:$${PATH_MSS:-0}:$$RESUME" = resources:1:1:1
	fi
	if test "$${PATH_MSS:-0}" != 0; then
	    test "$${TAP_GUEST:-sharing}:$${DOWNLOAD:-0}:$$PATH_MSS" = resources:1:1
	fi
	if test "$${TAIL:-0}" != 0; then
	    test "$${TAP_GUEST:-sharing}:$$TAIL:$${IDLE:-0}:$${ACCEPT:-0}:$${DATAGRAM:-0}:$${MQTT:-0}:$${SNTP:-0}" = streams:1:0:0:0:0:0
	fi
	if test "$${IDLE:-0}" != 0; then
	    test "$${TAP_GUEST:-sharing}:$$IDLE:$${ACCEPT:-0}:$${DATAGRAM:-0}:$${MQTT:-0}:$${SNTP:-0}" = streams:1:0:0:0:0
	    processes=(--pid --fork --kill-child)
	fi
	modes=(stream pressure)
	export http_profile="$${TAP_GUEST:-sharing}"
	if test "$${TAP_GUEST:-sharing}" = listening; then modes=(listener)
	elif test "$${TAP_GUEST:-sharing}" = streams; then
	    modes=(streams)
	    case "$${WORKERS:-none}" in
	        both|cancel) test "$${DATAGRAM:-0}:$${CHAT:-0}" = 1:0;;
	        none) ;;
	        *) exit 1;;
	    esac
	    if test "$${SNTP:-0}" = 1; then
	        test "$${ACCEPT:-0}:$${DATAGRAM:-0}:$${MQTT:-0}:$${MDNS:-0}" = 0:0:0:0
	    fi
	    if test "$${MQTT:-0}" = 1; then
	        test "$${ACCEPT:-0}:$${DATAGRAM:-0}" = 0:0
	    fi
	elif test "$${TAP_GUEST:-sharing}" = gallery; then
	    if test "$${RESET_ON_CLOSE:-0}" = 1; then
	        test "$${RELOAD:-0}" = 0 && test "$${REDIRECTS:-0}" = 0 || exit 1
	        command -v ss >/dev/null
	        modes=(preview blocked gallery)
	    elif test "$${REDIRECTS:-0}" = 1; then
	        test "$${RELOAD:-0}" = 0
	        export http_profile=gallery/redirects
	        modes=(follow foreign credentials ambiguous loop limit class)
	    elif test "$${RELOAD:-0}" = 1; then
	        export http_profile=gallery/reload
	        modes=(cold revalidate fresh changed mismatch)
	    else modes=(gallery reordered preview blocked duplicate)
	    fi
	elif test "$${TAP_GUEST:-sharing}" = resources; then
	    if test "$${SERVICE:-0}" = 1; then
	        test "$${DNS_TTL:-0}" = 0 && test "$${DNS_TCP:-0}" = 0 && test "$${UPLOAD:-0}" = 0 || exit 1
	        if test "$${ORIGIN_TLS:-0}" = 1; then
	            test "$${REFUSALS:-0}" = 0
	            modes=(trusted untrusted wrongname outdated nogrant)
	        elif test "$${REFUSALS:-0}" = 1; then modes=(probes)
	        else modes=(direct fallback alternate alias expire wrongid truncated); fi
	    elif test "$${DOWNLOAD:-0}" = 1; then
	        test "$${DNS_TTL:-0}:$${DNS_TCP:-0}:$${UPLOAD:-0}" = 0:0:0
	        export http_profile=resources/download
	        if test "$${RESUME:-0}" = 1; then modes=(ranges replacement changed)
	        else modes=(ranges replacement missing); fi
	    elif test "$${UPLOAD:-0}" = 1; then
	        test "$${DNS_TTL:-0}" = 0 && test "$${DNS_TCP:-0}" = 0 || exit 1
	        export http_profile=resources/upload
	        modes=(upload retry conflict-put early)
	    elif test "$${DNS_TTL:-0}" = 1; then modes=(retain expire replace alias)
	    elif test "$${DNS_TCP:-0}" = 1; then modes=(resources alternate truncated oversize silence encoded)
	    elif test "$${SEPARATE_READER:-0}" = 1; then modes=(resources reader-altered encoded)
	    else modes=(resources encoded); fi
	elif test "$$IP_VERSION" = 6; then modes+=(refused conflict)
	fi
	for mode in "$${modes[@]}"; do
	    mkdir "$$mode"
	    MODE="$$mode" unshare --user --map-root-user --net "$${processes[@]}" bash <<'NET'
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
	if test "$$IP_VERSION" = 6; then
	    peer=2001:db8:1::2
	    guest_address=2001:db8:1::15
	    endpoint="[$$peer]"
	    ip -6 addr add fe80::2/64 nodad dev guest-tap
	    ip -6 addr add "$$peer/64" nodad dev guest-tap
	    if test "$$MODE" = conflict; then ip -6 addr add "$$guest_address/64" nodad dev guest-tap; fi
	    service=(--dhcp-range=2001:db8:1::,ra-only,64,1h --enable-ra)
	    firewall="$${IP6TABLES:-ip6tables}"
	else
	    peer=10.0.2.2
	    guest_address=10.0.2.15
	    endpoint="$$peer"
	    ip -4 addr add "$$peer/24" dev guest-tap
	    service=(--dhcp-range=10.0.2.15,10.0.2.15,255.255.255.0,1h --dhcp-option=3,10.0.2.2 --dhcp-option=6,10.0.2.2)
	    firewall=iptables
	fi
	isolated() {
	    links=$$(ip -o link show | awk '{print $$2}' | xargs)
	    routes=$$(ip -4 route show | awk '{print $$1,$$2,$$3}')
	    routes6=$$(ip -6 route show | awk '{print $$1,$$2,$$3}')
	    test "$$links" = 'lo: guest-tap:'
	    if test "$$IP_VERSION" = 6; then
	        test -z "$$routes"
	        test "$$routes6" = $$'2001:db8:1::/64 dev guest-tap\nfe80::/64 dev guest-tap'
	    else
	        test "$$routes" = '10.0.2.0/24 dev guest-tap'
	        test -z "$$routes6"
	    fi
	}
	isolated
	ip -o link show >"$$MODE/links.log"
	ip -"$$IP_VERSION" route show >"$$MODE/routes.log"
	if test "$$MODE" = streams && test "$${TAIL:-0}" = 1; then
	    # Accept the first four-byte write. Drop the second exactly
	    # once after TAP capture, leaving the repair and other ports live.
	    length=44
	    if test "$$IP_VERSION" = 6; then length=64; fi
	    rule=(-i guest-tap -s "$$guest_address" -d "$$peer" -p tcp --sport 41901 --dport 18183 \
	          --tcp-flags ALL PSH,ACK -m length --length "$$length" -m statistic --mode nth --every 1000 --packet 0)
	    "$$firewall" -A INPUT "$${rule[@]}" -j ACCEPT
	    "$$firewall" -A INPUT "$${rule[@]}" -j DROP
	fi
	if test "$$MODE" = streams && test "$${IDLE:-0}" = 1; then
	    # Only bare Linux ACKs to the first echo socket. The SYN ACK,
	    # the next source port and the independent reader remain live.
	    length=40
	    if test "$$IP_VERSION" = 6; then length=60; fi
	    "$$firewall" -A OUTPUT -o guest-tap -s "$$peer" -d "$$guest_address" -p tcp --sport 18183 --dport 41901 \
	        --tcp-flags ALL ACK -m length --length "$$length" -j DROP
	fi
	if test "$$MODE" = retry; then
	    # Drop the first full upload segment at Linux input. The TAP
	    # records both attempts. All other socket traffic is unaffected.
	    "$$firewall" -A INPUT -i guest-tap -s "$$guest_address" -d "$$peer" -p tcp --sport 41911 --dport 18184 \
	        -m length --length 252:412 -m statistic --mode nth --every 1000 --packet 0 -j DROP
	fi
	if test "$$MODE" = pressure; then
	    # Drop one DNS reply and one slow TCP data packet before the TAP.
	    rule=(-o guest-tap -s "$$peer" -d "$$guest_address")
	    once=(-m statistic --mode nth --every 100 --packet 0 -j DROP)
	    "$$firewall" -A OUTPUT "$${rule[@]}" -p udp --sport 53 --dport 41674 "$${once[@]}"
	    "$$firewall" -A OUTPUT "$${rule[@]}" -p tcp --sport 18181 --dport 41811 -m length --length 576:1500 "$${once[@]}"
	fi
	if test "$$MODE" = listener; then
	    service+=(--port=0)
	elif test "$${ORIGIN_TLS:-0}" = 1; then
	    $(origin_identity)
	elif test "$$MODE" = probes; then
	    command -v ss >/dev/null
	    printf '%s\n' \
	        'set -eu' \
	        'case "$$SOCAT_PEERPORT" in 41934|41935) ;; *) exit 1;; esac' \
	        'path="probes/$$SOCAT_PEERPORT"' \
	        'test ! -e "$$path.bytes"' \
	        'exec /bin/dd bs=1 count=97 status=none >"$$path.bytes"' >probes/read
	elif test "$${TAP_GUEST:-sharing}" = gallery || test "$${TAP_GUEST:-sharing}" = resources; then
	    make -C "$$MODE" --no-print-directory -f "$$NETWORK/examples/$$http_profile/peer.mk" prepare
	    sed "s/listen 127.0.0.1/listen $$endpoint/" "$$NETWORK/examples/$$http_profile/nginx.conf" >"$$MODE/nginx.conf"
	elif test "$$MODE" = streams && test "$${MQTT:-0}" = 1; then
	    command -v ss >/dev/null
	elif test "$$MODE" = streams && test "$${SNTP:-0}" = 1; then
	    service+=(--host-record=catalog.invalid,192.0.2.93,2001:db8::93,60)
	elif test "$$MODE" = streams && test "$${WORKERS:-none}" != none; then
	    mkdir streams/site
	    printf 'resource%.0s' {1..1024} >streams/site/asset
	    sed "s/listen 127.0.0.1/listen $$endpoint/" "$$NETWORK/examples/resources/nginx.conf" >streams/nginx.conf
	elif test "$$MODE" = streams && test "$${CHAT:-0}" = 1; then
	    test "$${DATAGRAM:-0}:$${ACCEPT:-0}" = 1:0
	elif test "$$MODE" = streams && test "$${DATAGRAM:-0}" = 1; then
	    test "$${ACCEPT:-0}" = 0
	    if test "$$IP_VERSION" = 6; then
	        ip -6 addr add 2001:db8:1::9/128 nodad noprefixroute dev guest-tap
	        ip -6 route replace 2001:db8:1::/64 dev guest-tap src "$$peer" metric 256
	    else
	        ip -4 addr add 10.0.2.9/32 noprefixroute dev guest-tap
	    fi
	    isolated
	    service+=(--host-record=catalog.invalid,192.0.2.93,2001:db8::93,60)
	elif test "$$MODE" = streams && test "$${ACCEPT:-0}" = 1; then
	    command -v ss >/dev/null
	elif test "$$MODE" = streams; then
	    printf '%s\n' 'set -eu' 'dd bs=1 count=4 status=none >streams/request' 'test "$$(cat streams/request)" = hold' 'head -c 8192 /dev/zero' >streams/hold
	else
	    make -C "$$MODE" --no-print-directory -f "$$NETWORK/examples/sharing/peer.mk" prepare
	    sed "s/listen 127.0.0.1/listen $$endpoint/" "$$NETWORK/examples/sharing/nginx.conf" >"$$MODE/nginx.conf"
	fi
	answer="$$peer"
	relay=0
	if test "$${DNS_TCP:-0}" = 1 && test "$$MODE" != encoded; then
	    relay=1
	elif test "$${SERVICE:-0}" = 1; then
	    case "$$MODE" in
	        fallback|alternate|wrongid|truncated) relay=1;;
	    esac
	fi
	if test "$$relay" = 1; then
	    test "$$http_profile" = resources
	    service+=(--port=1053)
	    if test "$$MODE" = alternate; then
	        if test "$$IP_VERSION" = 6; then answer=2001:db8:1::9; else answer=10.0.2.9; fi
	    fi
	fi
	if test "$$MODE" = refused; then answer=2001:db8:1::9; fi
	answers=("--address=/omega.invalid/$$answer" --local-ttl=60)
	if test "$${DNS_TTL:-0}" = 1 || test "$${SERVICE:-0}" = 1; then
	    test "$$http_profile" = resources
	    case "$$MODE" in
	        trusted|untrusted|wrongname|outdated|nogrant|retain|probes|direct|fallback|alternate|wrongid|truncated) ;;
	        expire) answers=("--address=/omega.invalid/$$answer" --local-ttl=2);;
	        replace)
	            printf '%s omega.invalid\n' "$$answer" >"$$MODE/records"
	            answers=("--addn-hosts=$$PWD/$$MODE/records" --local-ttl=60);;
	        alias) answers=("--host-record=target.invalid,$$answer" --cname=omega.invalid,target.invalid --local-ttl=60);;
	        *) exit 1;;
	    esac
	fi
	LD_LIBRARY_PATH="$${DNS_LIB:-$${LD_LIBRARY_PATH:-}}" "$$DNSMASQ" \
	    --no-daemon --conf-file=/dev/null --no-hosts --no-resolv --log-queries --log-dhcp --no-ping \
	    --bind-interfaces --interface=guest-tap --except-interface=lo --dhcp-leasefile="$$PWD/$$MODE/leases" \
	    "$${service[@]}" \
	    "$${answers[@]}" --log-facility=- --pid-file= >"$$MODE-dns.log" 2>&1 &
	peers=($$!)
	trap 'kill "$${peers[@]}" 2>/dev/null || true' EXIT
	serial=()
	token_peer=
	if test "$$relay" = 1; then
	    $(start_dns_tcp)
	fi
	if test "$$MODE" = streams && test "$${MQTT:-0}" = 1; then
	    isolated
	    if test "$${MDNS:-0}" = 1; then
	        $(start_mdns)
	    fi
	    $(start_mqtt)
	elif test "$$MODE" = streams && test "$${SNTP:-0}" = 1; then
	    isolated
	    $(start_sntp)
	    if test "$${CLOCK_TOKEN:-0}" = 1; then
	        $(start_token)
	    fi
	elif test "$$MODE" = streams && test "$${DATAGRAM:-0}" = 1; then
	    isolated
	    profile=()
	    if test "$${WORKERS:-none}" != none; then
	        timeout 125 "$$NGINX_BIN" -g 'user root;' -p "$$PWD/streams/" -e stderr -c "$$PWD/streams/nginx.conf" >streams/http.log 2>&1 &
	        peers+=($$!)
	        if test "$$WORKERS" = cancel; then profile+=(--silent); else profile+=(--single); fi
	    elif test "$${CHAT:-0}" = 1; then profile+=(--chat); fi
	    timeout 100 "$$NETWORK/build/datagram-peer/datagram_peer" "$${profile[@]}" </dev/null >streams/peer.log 2>&1 &
	    responder=$$!
	    peers+=($$responder)
	elif test "$$MODE" = streams && test "$${ACCEPT:-0}" = 1; then
	    : # This guest listens. Wait for its startup signal below.
	elif test "$$MODE" = streams; then
	    "$$SOCAT" -T45 "TCP$$IP_VERSION-LISTEN:18182,bind=$$endpoint,reuseaddr" 'EXEC:/bin/sh streams/hold' </dev/null >streams/hold.log 2>&1 &
	    peers+=($$!)
	    "$$SOCAT" -T45 "TCP$$IP_VERSION-LISTEN:18183,bind=$$endpoint,reuseaddr,fork" 'EXEC:/bin/dd bs=1 count=8 status=none' </dev/null >streams/echo.log 2>&1 &
	    peers+=($$!)
	elif test "$$MODE" = probes; then
	    isolated
	    timeout 100 "$$SOCAT" -u -T45 "TCP$$IP_VERSION-LISTEN:18184,bind=$$endpoint,reuseaddr,fork,max-children=2" \
	        'EXEC:/bin/sh probes/read' </dev/null >probes/peer.log 2>&1 &
	    peers+=($$!)
	elif test "$$MODE" != listener; then
	    timeout 125 "$$NGINX_BIN" -g 'user root;' -p "$$PWD/$$MODE/" -e stderr -c "$$PWD/$$MODE/nginx.conf" >"$$MODE-http.log" 2>&1 &
	    peers+=($$!)
	fi
	for attempt in {1..50}; do
	    if test "$${WORKERS:-none}" != none && ! test -s streams/nginx.pid; then sleep .1; continue; fi
	    if test "$$MODE" = probes && ss -Htnl 'sport = :18184' | grep -q 18184; then : >probes/listening; fi
	    if { test "$$MODE" = listener || test "$$MODE" = streams || test -f probes/listening || test -s "$$MODE/nginx.pid"; } && test -s "$$MODE-dns.log" && grep -q started "$$MODE-dns.log"; then break; fi
	    sleep .1
	done
	for peer_pid in "$${peers[@]}"; do kill -0 "$$peer_pid" || { cat "$$MODE-dns.log"; exit 1; }; done
	if test "$$MODE" = probes; then test -f probes/listening
	elif test "$$MODE" != listener && test "$$MODE" != streams; then test -s "$$MODE/nginx.pid"; fi
	if test "$${WORKERS:-none}" != none; then test -s streams/nginx.pid; fi
	grep -q started "$$MODE-dns.log"
	isolated
	if test "$${ORIGIN_TLS:-0}" = 1; then
	    rm "$$MODE/origin.key"
	    $(start_gateway)
	fi
	: >"$$MODE.log"
	timeout 110 "$$QEMU" -machine q35 -cpu Haswell -accel tcg -smp 1 -m 256 -bios "$$OVMF" \
	    -drive format=raw,snapshot=on,file=fat:esp \
	    -netdev tap,id=lab,ifname=guest-tap,script=no,downscript=no,vhost=off,vnet_hdr=off \
	    -device virtio-net-pci,netdev=lab,addr=19.0,disable-modern=on,disable-legacy=off,romfile=,mac=52:54:00:12:34:56 \
	    -object filter-dump,id=capture,netdev=lab,file="$$MODE.pcap" \
	    -monitor none -display none -serial file:"$$MODE.log" "$${serial[@]}" -no-reboot </dev/null >"$$MODE-qemu.log" 2>&1 &
	guest=$$!
	trap 'kill "$${peers[@]}" "$$guest" 2>/dev/null || true' EXIT
	if test "$$MODE" = replace; then
	    # Change the DNS answer after HTTP is underway. The existing
	    # permit is still live. Only a new lookup sees the new address.
	    while kill -0 "$$guest" 2>/dev/null && ! test -s "$$MODE/access.log"; do
	        if grep -aq 'Cathedral kernel: user bundle exited' "$$MODE.log"; then break; fi
	        sleep .04
	    done
	    test -s "$$MODE/access.log"
	    if test "$$IP_VERSION" = 6; then answer=2001:db8:1::9; else answer=10.0.2.9; fi
	    printf '%s omega.invalid\n' "$$answer" >"$$MODE/records"
	    kill -HUP "$${peers[0]}"
	elif test "$${RESET_ON_CLOSE:-0}" = 1 && test "$$MODE" = preview; then
	    while kill -0 "$$guest" 2>/dev/null; do
	        if grep -aq 'Gallery withholding image reads' "$$MODE.log"; then
	            ss -Htno '( sport = :18184 and dport = :41910 )' >"$$MODE/stalled.txt"
	            if awk '$$1=="ESTAB" && $$3>0 && $$0 ~ /timer:\(persist,/ {held++} END {exit held!=1}' "$$MODE/stalled.txt"; then break; fi
	        fi
	        if grep -aq 'Gallery cancelled unread preview\|Cathedral kernel: user bundle exited' "$$MODE.log"; then break; fi
	        sleep .04
	    done
	elif test "$$MODE" = streams && test "$${ACCEPT:-0}" = 1; then
	    $(connect_workers)
	elif test "$$MODE" = listener; then
	    $(connect_listener)
	elif test "$$MODE" = stream || test "$$MODE" = pressure; then
	    # Evict a real Linux cache entry mid-transfer. Subsequent server
	    # packets now depend on a reply from the installed guest address.
	    while kill -0 "$$guest" 2>/dev/null && ! grep -aq 'Network reader withholding first page credit' "$$MODE.log"; do
	        if grep -aq 'Cathedral kernel: user bundle exited' "$$MODE.log"; then break; fi
	        sleep .04
	    done
	    grep -aq 'Network reader withholding first page credit' "$$MODE.log"
	    ip neigh show dev guest-tap >"$$MODE/neighbors.log"
	    grep -Fq "$$guest_address lladdr 52:54:00:12:34:56" "$$MODE/neighbors.log"
	    ip neigh del "$$guest_address" dev guest-tap
	fi
	while kill -0 "$$guest" 2>/dev/null && ! grep -aq 'Cathedral kernel: user bundle exited' "$$MODE.log"; do sleep .2; done
	if test "$${RESET_ON_CLOSE:-0}" = 1; then
	    # Observe the same Linux namespace before stopping either peer.
	    ss -Htnl 'sport = :18184' >"$$MODE/listener.txt"
	    ss -Htan '( sport = :18184 and dport = :41910 )' >"$$MODE/after.txt"
	fi
	if test "$$MODE" = probes; then
	    for attempt in {1..50}; do
	        if test "$$(grep -c 'Connection reset by peer' probes/peer.log)" = 2 && test -f probes/41934.bytes && test -s probes/41935.bytes; then break; fi
	        sleep .04
	    done
	    ss -Htan '( sport = :18184 and ( dport = :41934 or dport = :41935 ) )' >probes/live
	fi
	kill "$$guest" 2>/dev/null || true
	wait "$$guest" || true
	trap 'kill "$${peers[@]}" 2>/dev/null || true' EXIT
	isolated
	if test "$$MODE" = retry || test "$${TAIL:-0}" = 1; then "$$firewall" -nvxL INPUT >"$$MODE/drops.log"; fi
	if test "$$MODE" = pressure || test "$${IDLE:-0}" = 1; then "$$firewall" -nvxL OUTPUT >"$$MODE/drops.log"; fi
	tail -18 "$$MODE.log"
	grep -aq 'Cathedral kernel: user bundle exited ok' "$$MODE.log"
	if test "$$MODE" = streams && test "$${DATAGRAM:-0}" = 1; then
	    grep -aq 'Cathedral kernel: initial program stopped: Returned(0)' streams.log
	    wait "$$responder"
	fi
	if test "$$MODE" = streams && test "$${MQTT:-0}" = 1; then
	    if test "$${MDNS:-0}:$${MDNS_CASE:-approved}" = 1:alternate; then
	        grep -aq 'Cathedral kernel: initial program stopped: Returned(37)' streams.log
	        kill -0 "$$subscriber"
	    else
	        grep -aq 'Cathedral kernel: initial program stopped: Returned(0)' streams.log
	        wait "$$subscriber"
	    fi
	    ss -Htan state established 'sport = :1883' >streams/live
	fi
	if test -n "$${token_peer:-}"; then wait "$$token_peer"; fi
	if test "$${ORIGIN_TLS:-0}" = 1; then wait "$$gateway"; fi
	NET
	    if test "$$mode" = streams; then
	        if test "$${MQTT:-0}" = 1; then
	            make --no-print-directory -f "$$NETWORK/examples/streams/mqtt/peer.mk" verify
	        elif test "$${SNTP:-0}" = 1; then
	            make --no-print-directory -f "$$NETWORK/examples/streams/sntp/peer.mk" verify
	        elif test "$${WORKERS:-none}" != none; then
	            make --no-print-directory -f "$$NETWORK/examples/streams/workers/peer.mk" verify
	        elif test "$${CHAT:-0}" = 1; then
	            make --no-print-directory -f "$$NETWORK/examples/streams/chat/peer.mk" verify
	        elif test "$${DATAGRAM:-0}" = 1; then
	            make --no-print-directory -f "$$NETWORK/examples/streams/datagrams/peer.mk" verify
	        elif test "$${ACCEPT:-0}" = 1; then
	            make --no-print-directory -f "$$NETWORK/examples/streams/incoming/peer.mk" verify
	        else
	            make --no-print-directory -f "$$NETWORK/examples/streams/peer.mk" verify
	        fi
	        exit 0
	    fi
	    if test "$$mode" = listener; then
	        make --no-print-directory -f "$$NETWORK/examples/listening/peer.mk" verify
	        exit 0
	    fi
	    if test "$$mode" = probes; then
	        MODE=probes make --no-print-directory -f "$$NETWORK/examples/resources/dns/service.mk" verify
	        exit 0
	    fi
	    if test "$${SERVICE:-0}" = 1; then
	        MODE="$$mode" make --no-print-directory -f "$$NETWORK/examples/resources/dns/service.mk" verify
	        continue
	    fi
	    if test "$${TAP_GUEST:-sharing}" = gallery || test "$${TAP_GUEST:-sharing}" = resources; then
	        MODE="$$mode" make --no-print-directory -f "$$NETWORK/examples/$$http_profile/peer.mk" verify
	        continue
	    fi
	    MODE="$$mode" TRANSPORT=tap make -C "$$mode" --no-print-directory -f "$$NETWORK/examples/sharing/peer.mk" verify
	done
	if test "$${SERVICE:-0}" = 1; then echo 'PASS: verified DNS and scoped HTTP dispatch'; exit 0; fi
	if test "$$http_profile" = resources/download; then echo 'PASS: bounded downloads and validator refusals'; exit 0; fi
	if test "$$http_profile" = resources/upload; then echo 'PASS: bounded binary upload and readback'; exit 0; fi
	if test "$${DNS_TTL:-0}" = 1; then echo 'PASS: DNS reuse, expiry and parent replacement'; exit 0; fi
	if test "$${DNS_TCP:-0}" = 1; then echo 'PASS: bounded DNS TCP fallback'; exit 0; fi
	if test "$$http_profile" = gallery/redirects; then echo 'PASS: bounded redirects and scoped refusals'; exit 0; fi
	if test "$$http_profile" = gallery/reload; then
	    make --no-print-directory -f "$$NETWORK/examples/gallery/reload/peer.mk" compare
	    exit 0
	fi
	if test "$${TAP_GUEST:-sharing}" = gallery; then echo 'PASS: bounded gallery, backpressure and cancellation'; exit 0; fi
	if test "$${TAP_GUEST:-sharing}" = resources; then echo 'PASS: HTTP connection reuse and isolated rejection'; exit 0; fi
	echo 'PASS: Linux TAP guests, neighbor refresh, stalled reader, independent subscription and loss recovery'
