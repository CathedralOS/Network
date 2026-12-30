# Run inside the freshly built bundle directory. Both QEMU backends use
# one private Unix socket. No host interface, DNS, bridge or TCP port.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
.PHONY: run
run:
	@test "$$(id -u)" != 0
	test -s esp/EFI/CATHEDRAL/BUNDLE.BIN
	test -s esp/EFI/BOOT/BOOTX64.EFI
	test -x "$$QEMU"
	test -s "$$OVMF"
	case "$$IP_VERSION" in 4|6) ;; *) exit 1;; esac
	umask 077
	parent_namespace=$$(readlink /proc/self/ns/net)
	test -n "$$parent_namespace"
	export parent_namespace
	case "$${DIRECT_HTTP:-0}" in
	    0) application=Chat; profiles=(allowed refused); checks=peer.mk;;
	    1) application=HTTP; profiles=(allowed); checks=http.mk;;
	    *) exit 1;;
	esac
	for profile in "$${profiles[@]}"; do
	    work=$$(mktemp -d "$$PWD/$$profile.XXXXXXXX")
	    echo "Direct $$application $$profile: $$work"
	    cp -R esp "$$work/left"
	    cp -R esp "$$work/right"
	    PROFILE="$$profile" WORK="$$work" unshare --user --map-root-user --net --pid --fork --kill-child bash <<'PRIVATE'
	set -eu -o pipefail
	cd "$$WORK"
	isolated() {
	    local namespace
	    namespace=$$(readlink /proc/self/ns/net)
	    test -n "$$namespace"
	    test "$$namespace" != "$$parent_namespace"
	    ip -o link show >links.txt
	    test "$$(awk '{print $$2}' links.txt)" = lo:
	    ip route show >routes.txt
	    ip -6 route show >>routes.txt
	    test ! -s routes.txt
	}
	isolated
	case "$$PROFILE" in
	    allowed) first=56; second=57;;
	    refused) first=58; second=59;;
	    *) exit 1;;
	esac
	boot() {
	    local station="$$1" server="$$2" number="$$3" directory="$$4"
	    timeout --kill-after=5 105 "$$QEMU" -machine q35 -cpu Haswell -accel tcg -smp 1 -m 256 -bios "$$OVMF" \
	        -drive "format=raw,snapshot=on,file=fat:$$directory" \
	        -netdev "stream,id=lab,server=$$server,addr.type=unix,addr.path=link.sock" \
	        -device "virtio-net-pci,netdev=lab,addr=19.0,disable-modern=on,disable-legacy=off,romfile=,mac=52:54:00:12:34:$$number" \
	        -object "filter-dump,id=capture,netdev=lab,file=$$station.pcap" \
	        -monitor none -display none -serial "file:$$station.log" -no-reboot </dev/null >"$$station-qemu.log" 2>&1 &
	    guests+=($$!)
	}
	guests=()
	trap 'kill "$${guests[@]}" 2>/dev/null || true' EXIT
	boot bob on "$$second" right
	for attempt in {1..100}; do
	    if test -S link.sock; then break; fi
	    sleep .05
	done
	test -S link.sock
	boot alice off "$$first" left
	for station in alice bob; do
	    while ! grep -aq 'Cathedral kernel: user bundle exited' "$$station.log" 2>/dev/null; do
	        if ! kill -0 "$${guests[@]}" 2>/dev/null; then break; fi
	        sleep .1
	    done
	    tail -n10 "$$station.log"
	    grep -aq 'Cathedral kernel: user bundle exited ok' "$$station.log"
	done
	kill "$${guests[@]}" 2>/dev/null || true
	for guest in "$${guests[@]}"; do wait "$$guest" || true; done
	trap - EXIT
	isolated
	PRIVATE
	    (cd "$$work" && PROFILE="$$profile" $(MAKE) --no-print-directory -f "$$NETWORK/examples/streams/guests/$$checks" verify)
	done

include $(dir $(lastword $(MAKEFILE_LIST)))capture.mk

.PHONY: replay verify
replay:
	@tool=build/inspect/inspect
	for family in 4 6; do
	    for profile in allowed refused; do
	        prefix="examples/streams/guests/$$profile-$$family-"
	        result="build/guests-$$profile-$$family-"
	        $(compare)
	    done
	done

verify:
	@tool="$$NETWORK/build/inspect/inspect"
	family="$$IP_VERSION"
	profile="$$PROFILE"
	prefix=
	result=
	$(compare)
	for station in alice bob; do
	    log="$$station.log"
	    grep -aFq 'Direct supervisor has no device' "$$log"
	    case "$$profile" in
	        allowed)
	            grep -aFq 'Chat direct worker has no device' "$$log"
	            grep -aFq 'Direct task and provider reclaimed' "$$log"
	            grep -aFq 'initial program stopped: Returned(0)' "$$log";;
	        refused)
	            grep -aFq 'Direct provider refused unlisted station before granting access' "$$log"
	            grep -aFq 'Direct supervisor denied launch' "$$log"
	            grep -aFq 'initial program stopped: Returned(37)' "$$log"
	            if grep -aEq 'Chat direct worker|Direct opens' "$$log"; then exit 1; fi;;
	        *) exit 1;;
	    esac
	    timeout 15 tshark -r "$$station.pcap" -o udp.check_checksum:TRUE -Tfields \
	        -e frame.number -e frame.len -e udp.payload -e udp.checksum.status -e icmpv6.checksum.status </dev/null |
	        awk -F '\t' 'BEGIN {OFS="\t"} ($$4!="" && $$4!=1) || ($$5!="" && $$5!=1) {exit 1} {print $$1,$$2,$$3}' >"$$station.tshark"
	    tail -n +2 "$$station.tsv" | cut -f1,3,11 | cmp - "$$station.tshark"
	done
	if test "$$profile" = allowed; then
	    grep -aFq 'Chat Alice sent hello and received ok' alice.log
	    grep -aFq 'Chat Bob received hello and sent ok' bob.log
	    grep -aFq 'Direct opens closes written read 1 1 5 2' alice.log
	    grep -aFq 'Direct opens closes written read 1 1 2 5' bob.log
	fi
