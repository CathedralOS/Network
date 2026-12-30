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

# Packet clocks can disagree. Compare the complete set of Ethernet frames
# and independently check the two application messages in capture order.
define compare
	case "$$family" in
	    4) left=192.0.2.1; right=192.0.2.2;;
	    6) left=2001:db8:2::1; right=2001:db8:2::2;;
	    *) exit 1;;
	esac
	for station in alice bob; do
	    capture="$$prefix$$station.pcap"
	    out="$$result$$station"
	    inspect() { timeout 15 "$$tool" "$$capture" "$$@" </dev/null; }
	    inspect --tsv frame.number --where "udp && !((ipv$$family.src==$$left && ipv$$family.dst==$$right) || (ipv$$family.src==$$right && ipv$$family.dst==$$left))" >"$$out.foreign"
	    test "$$(wc -l <"$$out.foreign")" = 1
	    inspect --tsv frame.offset,frame.length,frame.captured,eth.src,eth.dst,eth.type,icmp.type,icmp.checksum_status,udp.checksum_status,udp.payload,arp.operation,arp.sender_ip,arp.target_ip,ndp.target.low,udp.src_port,udp.dst_port >"$$out.tsv"
	    awk -F '\t' -v profile="$$profile" -v family="$$family" -v size="$$(wc -c <"$$capture")" \
	        -v base_mac="$$((0x525400123456))" -v solicited_mac="$$((0x3333ff000000))" \
	        -v firmware_mac="$$((0x3333ff123456))" -v broadcast="$$((0xffffffffffff))" \
	        -v base_ip="$$((0xc0000200))" '
	        BEGIN {
	            first=base_mac + (profile=="refused" ? 2 : 0)
	            offset=40
	        }
	        NR==1 {next}
	        {
	            if ($$2!=offset || $$3!=$$4 || $$3>86 || $$3<42) bad=1
	            offset+=$$3+16
	            local_id=$$5-first+1
	            remote_id=3-local_id
	            remote_mac=first+remote_id-1
	            if (local_id!=1 && local_id!=2) bad=1
	        }
	        # OVMF sometimes checks its link-local address before starting
	        # the kernel. Verify the packet bytes below on both profiles.
	        $$8==131 || ($$8==135 && $$3==78) {
	            if ($$7!=34525 || $$9!=2 || $$6!=firmware_mac+($$5-base_mac)) bad=1
	            if ($$8==131 && ($$3!=86 || ++reports[local_id]>2)) bad=1
	            if ($$8==135 && ++probes[local_id]>1) bad=1
	            next
	        }
	        profile!="allowed" {bad=1; next}
	        family==4 && $$7==2054 {
	            if ($$3!=42 || $$13!=base_ip+local_id || $$14!=base_ip+remote_id) bad=1
	            if ($$12==1 && $$6==broadcast) requests[local_id]++
	            else if ($$12==2 && $$6==remote_mac) replies[local_id]++
	            else bad=1
	            next
	        }
	        family==6 && $$8!="" {
	            if ($$7!=34525 || $$3!=86 || $$9!=2) bad=1
	            if ($$8==135 && $$6==solicited_mac+remote_id && $$15==remote_id) requests[local_id]++
	            else if ($$8==136 && $$6==remote_mac && $$15==local_id) replies[local_id]++
	            else bad=1
	            next
	        }
	        {
	            messages++
	            if ($$10!=2 || $$6!=remote_mac || local_id!=messages || $$16!=41929+local_id || $$17!=41929+remote_id) bad=1
	            if ($$7!=(family==4 ? 2048 : 34525) || $$3!=(family==4 ? 42 : 62)+length($$11)/2) bad=1
	            if ("x" $$11!=(local_id==1 ? "x68656c6c6f" : "x6f6b")) bad=1
	        }
	        END {
	            if (bad || offset!=size+16) exit 1
	            if (profile=="refused") exit messages!=0
	            if (messages!=2 || !requests[1] || !requests[2] || !replies[1] || !replies[2]) exit 1
	        }
	    ' "$$out.tsv"
	    tail -n +2 "$$out.tsv" | cut -f2,3,8 | while read -r offset length kind; do
	        frame=$$(od -An -v -tx1 -j "$$offset" -N "$$length" "$$capture" | tr -d ' \n')
	        # Require an unspecified source, the station's solicited-node
	        # group and the exact MLDv1 or duplicate-address payload. The
	        # inspector verified the two checksum bytes represented by ????.
	        if test "$$kind" = 131 || test "$$length" = 78; then
	            suffix="$${frame:22:2}"
	            ethernet="3333ff1234$${suffix}5254001234$${suffix}86dd"
	            group="ff0200000000000000000001ff1234$$suffix"
	            addresses="00000000000000000000000000000000$$group"
	            if test "$$kind" = 131; then
	                [[ "$$frame" = "$${ethernet}6000000000200001$${addresses}3a000502000001008300"????"00000000$$group" ]]
	            else
	                [[ "$$frame" = "$${ethernet}6000000000183aff$${addresses}8700"????"00000000fe80000000000000505400fffe1234$$suffix" ]]
	            fi
	        fi
	        echo "$$frame"
	    done | LC_ALL=C sort >"$$out.frames"
	done
	cmp "$${result}alice.frames" "$${result}bob.frames"
	echo "PASS: direct Chat IPv$$family $$profile, $$(wc -l <"$${result}alice.frames") matching Ethernet frames"
endef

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
