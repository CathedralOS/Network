# Run with the pinned compiler and kernel prepared in README.md.
# Only the child namespace may start QEMU and the synthetic peers.
DNS_LOSS ?= 0
ifneq ($(DNS_LOSS),0)
ifneq ($(GUEST),cathedral)
$(error DNS_LOSS=1 requires GUEST=cathedral)
endif
ifneq ($(DNS_LOSS),1)
$(error Expected DNS_LOSS=0 or DNS_LOSS=1)
endif
endif

# Build all host tools in a fresh export with the same compiler as the
# staged application. Each utility exercises its own acceptance boundary.
define build_harness
	timeout 300 "$$OMEGA_BIN" build --target linux_x86_64 --build-dir build/host/harness tools/boot/harness/build.omg </dev/null
	harness="$$PWD/build/host/harness/cathedral_harness"
	timeout 60 "$$harness" --self-test </dev/null
endef

define build_host_tools
	for tool in omega-component-packager omega-component-elf omega-user-builder omega-user-manifest omega-user-linker bundle-v2; do
	    timeout 180 "$$harness" --build-tool "$$PWD" "$$OMEGA_BIN" linux_x86_64 "$$tool" "$$OMEGA_LIBRARY_ROOT" </dev/null
	done
	host="$$PWD/build/host"
	packager="$$host/omega-component-packager/cathedral_omega_component_packager"
	extractor="$$host/omega-component-elf/cathedral_omega_component_elf"
	builder="$$host/omega-user-builder/cathedral_omega_user_builder"
	manifest="$$host/omega-user-manifest/cathedral_process_manifest"
	linker="$$host/omega-user-linker/cathedral_omega_user_linker"
	bundle="$$host/bundle-v2/cathedral_bundle_v2"
	tools=("$$packager" "$$extractor" "$$builder" "$$manifest" "$$linker" "$$bundle")
	for tool in "$${tools[@]}"; do timeout 10 "$$tool" --self-test </dev/null; done
endef

.PHONY: check-tools
check-tools:
	@tmp=$$(mktemp -d)
	trap 'rm -rf -- "$$tmp"' EXIT
	git -C "$(CATHEDRAL)" archive HEAD | tar -xC "$$tmp"
	OMEGA_BIN=$$(realpath -- "$$(command -v "$(OMEGA)")")
	OMEGA_LIBRARY_ROOT=$$(realpath -- "$$OMEGA_LIBRARY_ROOT")
	export OMEGA_LIBRARY_ROOT
	cd "$$tmp"
	$(build_harness)
	$(build_host_tools)
	status=0
	timeout 10 "$$builder" build-user-root-options </dev/null 2>usage.log || status=$$?
	test "$$status" = 2
	grep -Fq build-user-root-options usage.log

define check_peers
	[[ "$$QEMU" = /* && "$$OVMF" = /* ]] || { echo 'Use absolute paths for QEMU and OVMF' >&2; exit 1; }
	test -x "$$QEMU" && test -s "$$OVMF" || { echo "Check QEMU and OVMF" >&2; exit 1; }
	modes=(allowed refused altered)
	if test "$(DNS_LOSS)" = 1; then
	    modes+=(recover denied silent)
	    command -v iptables >/dev/null
	    command -v tshark >/dev/null
	fi
	if test "$(SNTP)" = 1; then
	    if test "$(CLOCK_TOKEN)" = 1; then
	        command -v mkfifo >/dev/null
	        timeout 180 "$$OMEGA_BIN" build --build-dir build/public-token examples/streams/sntp/token/build.omg </dev/null
	        $(MAKE) --no-print-directory -f examples/streams/sntp/token/peer.mk check DIR=build/public-token
	    fi
	    export CHRONYD="$${CHRONYD:-chronyd}"
	    for peer in "$$CHRONYD" ss tshark; do command -v "$$peer" >/dev/null; done
	elif test "$(MQTT)" = 1; then
	    if test "$(MDNS)" = 1; then
	        export AVAHI="$${AVAHI:-avahi-daemon}"
	        for tool in "$$AVAHI" chroot ldd; do command -v "$$tool" >/dev/null; done
	    fi
	    export MOSQUITTO="$${MOSQUITTO:-mosquitto}" MQTT_PUB="$${MQTT_PUB:-mosquitto_pub}" MQTT_SUB="$${MQTT_SUB:-mosquitto_sub}"
	    for peer in "$$MOSQUITTO" "$$MQTT_PUB" "$$MQTT_SUB" ss tshark; do command -v "$$peer" >/dev/null; done
	elif test "$(DATAGRAM)" = 1; then
	    if test "$(WORKERS)" != none; then
	        export NGINX_BIN="$${NGINX_BIN:-nginx}"
	        command -v "$$NGINX_BIN" >/dev/null
	    fi
	    command -v tshark >/dev/null
	    timeout 180 "$$OMEGA_BIN" build --build-dir build/datagram-peer examples/streams/datagrams/peer/build.omg </dev/null
	elif test "$(GUEST)" = listening || test "$(GUEST)" = streams; then
	    export SOCAT="$${SOCAT:-socat}"
	    command -v "$$SOCAT" >/dev/null
	    command -v tshark >/dev/null
	elif test "$(GUEST)" != cathedral; then
	    if test "$(GUEST)" = events; then modes=(allowed refused media unsafe)
	    elif test "$(GUEST)" = sharing; then modes=(stream pressure ambiguous allowed refused cancelled expired stale disconnected)
	    elif test "$(GUEST)" = concurrent; then
	        modes+=(stalled dropped)
	        command -v iptables >/dev/null
	    else modes+=(offorigin duplicate foreign broad mismatch)
	    fi
	    export NGINX_BIN="$${NGINX_BIN:-nginx}"
	    command -v "$$NGINX_BIN" >/dev/null
	    command -v tshark >/dev/null
	else
	    test -x "$$NETWORK/build/guest-web/cathedral_http"
	fi
	test -x "$$NETWORK/build/inspect/inspect"
	test -s "$$LAB/Cathedral/build/boot-harness-rs/omega-kernel/out/cathedral.exe"
endef

.PHONY: package tap
package smoke tap:
	@for path in "$$LAB" "$$LLVM_BIN" "$$OMEGA_BIN" "$$OMEGA_LIBRARY_ROOT"; do
	    [[ "$$path" = /* ]] || { echo 'Set absolute paths as shown in examples/cathedral/README.md' >&2; exit 1; }
	done
	NETWORK="$$PWD"
	if test "$@" = tap; then
	    case "$(GUEST)" in
	        sharing|listening|streams|resources|gallery) export TAP_GUEST="$(GUEST)";;
	        *) echo 'Use GUEST=sharing, GUEST=streams, GUEST=gallery, GUEST=resources or GUEST=listening for tap' >&2; exit 1;;
	    esac
	    if test "$(GUEST)" = sharing || test "$(IDLE)" = 1 || test "$(TAIL)" = 1; then
	        if test "$(IP_VERSION)" = 6; then
	            export IP6TABLES="$${IP6TABLES:-ip6tables}"
	            command -v "$$IP6TABLES" >/dev/null
	        else command -v iptables >/dev/null
	        fi
	    fi
	    if test "$(ORIGIN_TLS)" = 1; then
	        test -x "$$NETWORK/build/gateway/guest_gateway"
	        for tool in openssl ss strace; do command -v "$$tool" >/dev/null; done
	    elif test "$(DNS_TCP)" = 1 || test "$(SERVICE)" = 1; then
	        export SOCAT="$${SOCAT:-socat}"
	        command -v "$$SOCAT" >/dev/null
	    fi
	    export WORKERS="$(WORKERS)" CHAT="$(CHAT)" TAIL="$(TAIL)" IDLE="$(IDLE)" CLOCK_TOKEN="$(CLOCK_TOKEN)" SNTP="$(SNTP)" MDNS="$(MDNS)" MQTT="$(MQTT)" ORIGIN_TLS="$(ORIGIN_TLS)" REFUSALS="$(REFUSALS)" SERVICE="$(SERVICE)" ACCEPT="$(ACCEPT)" DATAGRAM="$(DATAGRAM)"
	    export IP_VERSION="$(IP_VERSION)" RELOAD="$(RELOAD)" REDIRECTS="$(REDIRECTS)" RESET_ON_CLOSE="$(RESET_ON_CLOSE)" DNS_TCP="$(DNS_TCP)" DNS_TTL="$(DNS_TTL)" UPLOAD="$(UPLOAD)" DOWNLOAD="$(DOWNLOAD)" PATH_MSS="$(PATH_MSS)" RESUME="$(RESUME)"
	fi
	if test "$@" != package; then
	    $(check_peers)
	elif test "$(DNS_LOSS)" = 1; then
	    echo 'DNS_LOSS requires smoke' >&2
	    exit 1
	fi
	# The gallery receipt contains hundreds of absolute paths. Keep the
	# full component input list within the 64 KiB user linker input.
	root="$$LAB"
	if test "$(GUEST)" = gallery; then root="$${GALLERY_ROOT:-/tmp}"; fi
	[[ "$$root" = /* ]] || { echo "Use an absolute gallery build directory" >&2; exit 1; }
	tmp=$$(mktemp -d "$$root/guest.XXXXXXXX")
	echo "Guest work directory: $$tmp"
	git -C "$$LAB/Cathedral" archive HEAD | tar -xC "$$tmp"
	$(stage_archive)
	cd "$$tmp"
	$(build_harness)
	timeout 180 "$$harness" --format "$$PWD" "$$OMEGA_BIN" HEAD
	timeout 180 "$$harness" --format-check "$$PWD" "$$OMEGA_BIN" HEAD
	git diff --quiet HEAD -- source/platform
	for cmd in source-layout check-boundary; do
	    timeout 300 "$$harness" "--$$cmd" "$$PWD" "$$OMEGA_BIN" linux_x86_64 "$$OMEGA_LIBRARY_ROOT" </dev/null
	done
	timeout 240 "$$OMEGA_BIN" build --compare-tests --build-dir build/adapter-test source/distribution/lab/network/Network/integrations/cathedral/build.omg </dev/null
	timeout 240 "$$OMEGA_BIN" build --compare-tests --build-dir build/sockets-test source/distribution/lab/network/Network/stack/sockets/build.omg </dev/null
	timeout 240 "$$OMEGA_BIN" build --compare-tests --build-dir build/question-tests source/distribution/lab/network/Network/examples/cathedral/service/build.omg </dev/null
	if test -n "$(filter streams resources gallery,$(GUEST))"; then
	    timeout 180 "$$OMEGA_BIN" build --compare-tests --build-dir build/stream-tests source/distribution/lab/network/Network/integrations/cathedral/streams/build.omg </dev/null
	    if test "$(SNTP)" = 1; then
	        for package in protocols clients; do
	            timeout 180 "$$OMEGA_BIN" build --compare-tests --build-dir "build/$$package-ntp" "source/distribution/lab/network/Network/$$package/ntp/build.omg" </dev/null
	        done
	    elif test "$(MQTT)" = 1; then
	        for package in protocols clients; do
	            timeout 180 "$$OMEGA_BIN" build --compare-tests --build-dir "build/$$package-mqtt" "source/distribution/lab/network/Network/$$package/mqtt/build.omg" </dev/null
	        done
	    elif test -n "$(filter resources gallery,$(GUEST))"; then
	        timeout 150 "$$OMEGA_BIN" build --compare-tests --build-dir build/http-tests source/distribution/lab/network/Network/clients/http/build.omg </dev/null
	    fi
	elif test "$(GUEST)" = sharing; then
	    timeout 120 "$$OMEGA_BIN" build --compare-tests --build-dir build/credit-tests "$(PACKAGE)/control/build.omg" </dev/null
	elif test "$(GUEST)" = events; then
	    timeout 240 "$$OMEGA_BIN" build --compare-tests --build-dir build/event-tests "$(PACKAGE)/subscription/build.omg" </dev/null
	fi
	if test -n "$(filter chromatic gallery,$(GUEST))"; then
	    timeout 240 "$$OMEGA_BIN" build --compare-tests --build-dir build/url-tests source/distribution/lab/network/Network/examples/chromatic/navigation/build.omg </dev/null
	fi
	if test "$(RELOAD)" = 1; then
	    timeout 240 "$$OMEGA_BIN" build --compare-tests --build-dir build/reload-tests "$(PACKAGE)/reload/build.omg" </dev/null
	fi
	$(build_host_tools)
	timeout 300 "$$builder" build-user-root-options "$$PWD" "$$OMEGA_BIN" linux_x86_64 \
	    "$$PWD/$(PACKAGE)" "$$LLVM_BIN/clang" "$$LLVM_BIN/ld.lld" \
	    "$$packager" "$$extractor" "$$manifest" "$$linker" "$$OMEGA_LIBRARY_ROOT" </dev/null
	out="$$PWD/build/omega-root-user/$(patsubst source/%,%,$(PACKAGE))"
	image_file="$$out/program.elf"
	test -s "$$image_file"
	digest=$$(sha256sum "$$image_file" | cut -d' ' -f1)
	grep -Fq "\"elf_sha256\": \"$$digest\"" "$$out/receipt.json"
	objdump -d "$$image_file" >build/network-guest.asm
	if grep -E '[[:space:]]v[a-z0-9]+[[:space:]]' build/network-guest.asm; then exit 1; fi
	dir="$$PWD/build/network-guest"
	mkdir -p "$$dir/esp/EFI/BOOT" "$$dir/esp/EFI/CATHEDRAL"
	# Source references aid comparison. Staging includes local work and
	# separately built artifacts, so preserve their actual digests too.
	revision() {
	    git -C "$$1" rev-parse --verify HEAD 2>/dev/null || echo unversioned
	}
	{
	    echo "Network $$(revision "$$NETWORK")"
	    echo "Cathedral $$(revision "$$LAB/Cathedral")"
	    echo "Omega-library $$(revision "$$OMEGA_LIBRARY_ROOT")"
	    if test -n "$(filter chromatic gallery,$(GUEST))"; then echo "Chromatic $(CHROMATIC_REV)"; fi
	    if test "$(DIRECT_HTTP)" = 1; then echo "Paired HTTP IPv$(IP_VERSION)"; fi
	    if test "$(DIRECT_CHAT)" = 1; then echo "Paired Chat IPv$(IP_VERSION)"; fi
	    echo "ELF bytes $$(stat -c %s "$$image_file")"
	    sha256sum "$$image_file" "$$OMEGA_BIN" "$$out/receipt.json" "$${tools[@]}"
	} >"$$dir/build.txt"
	export SEPARATE_READER="$(SEPARATE_READER)"
	reader_image="$$image_file"
	if test "$(WORKERS)" != none; then
	    $(call prepare_reader,0)
	    $(build_reader)
	    asset_image="$$reader_image"
	    cat "$$reader_work/build.txt" >>"$$dir/build.txt"
	    $(call prepare_reader,1)
	    $(build_reader)
	    if cmp -s "$$reader_image" "$$asset_image"; then exit 1; fi
	    cat "$$reader_work/build.txt" >>"$$dir/build.txt"
	elif test "$$SEPARATE_READER" = 1 || test "$(CHAT)" = 1 || test "$(DIRECT_HTTP)" = 1; then
	    $(call prepare_reader,$(CHAT))
	    $(build_reader)
	    if cmp -s "$$reader_image" "$$image_file"; then exit 1; fi
	    cat "$$reader_work/build.txt" >>"$$dir/build.txt"
	fi
	find source/distribution/lab/network/Network -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum >"$$dir/staged.sha256"
	{
	    if test "$(SERVICE)" = 0 && { test "$(GUEST)" = sharing || test -n "$(filter streams resources gallery,$(GUEST))"; }; then
	        if test "$(CLOCK_TOKEN)" = 1 || test "$(WORKERS)" != none; then
	            sed 's/^CATHEDRAL_LAUNCH_COUNT=2$$/CATHEDRAL_LAUNCH_COUNT=3/;s/^CATHEDRAL_CHANNEL_LIMITS=4,0,0$$/CATHEDRAL_CHANNEL_LIMITS=4,0,0,0/;s/^CATHEDRAL_CPU_LIMITS=0,0,0$$/CATHEDRAL_CPU_LIMITS=0,0,0,0/' "$$NETWORK/examples/sharing/bundle.env"
	            if test "$(WORKERS)" != none; then
	                sed -n 's/^CATHEDRAL_LAUNCH_1_/CATHEDRAL_LAUNCH_2_/p' "$$NETWORK/examples/sharing/bundle.env"
	                printf 'CATHEDRAL_LAUNCH_2_ELF=%s\n' "$$asset_image"
	            else
	                cat "$$NETWORK/examples/streams/sntp/token/bundle.env"
	                printf 'CATHEDRAL_LAUNCH_2_ELF=%s\n' "$$image_file"
	            fi
	        else cat "$$NETWORK/examples/sharing/bundle.env"
	        fi
	        printf 'CATHEDRAL_LAUNCH_1_ELF=%s\n' "$$reader_image"
	    else cat "$$NETWORK/examples/cathedral/bundle.env"
	    fi
	    printf 'CATHEDRAL_INIT_ELF=%s\nCATHEDRAL_LAUNCH_0_ELF=%s\n' "$$image_file" "$$image_file"
	} >"$$dir/bundle.env"
	timeout 30 "$$bundle" "$$dir/bundle.env" "$$dir/esp/EFI/CATHEDRAL/BUNDLE.BIN"
	sha256sum "$$dir/esp/EFI/CATHEDRAL/BUNDLE.BIN" "$$dir/staged.sha256" >>"$$dir/build.txt"
	if test "$@" = package; then
	    echo "Cathedral bundle: $$dir/esp/EFI/CATHEDRAL/BUNDLE.BIN"
	    exit 0
	fi
	cp "$$LAB/Cathedral/build/boot-harness-rs/omega-kernel/out/cathedral.exe" "$$dir/esp/EFI/BOOT/BOOTX64.EFI"
	sha256sum "$$dir/esp/EFI/BOOT/BOOTX64.EFI" "$$NETWORK/build/inspect/inspect" >>"$$dir/build.txt"
	if test "$(CLOCK_TOKEN)" = 1; then
	    sha256sum "$$NETWORK/build/public-token/public_token" >>"$$dir/build.txt"
	fi
	if test "$(ORIGIN_TLS)" = 1; then
	    sha256sum "$$NETWORK/build/gateway/guest_gateway" >>"$$dir/build.txt"
	fi
	export NETWORK PEER="$$NETWORK/build/guest-web/cathedral_http"
	export DNSMASQ="$${DNSMASQ:-dnsmasq}" QEMU OVMF
	cd "$$dir"
	if test "$@" = tap; then
	    TOKEN_CASE=supplied SNTP_CASE=observed MDNS_CASE=approved make --no-print-directory -f "$$NETWORK/examples/sharing/tap.mk" run
	    if test "$(SNTP)" = 1; then
	        mkdir alarm
	        cp -a esp alarm/
	        TOKEN_CASE=supplied SNTP_CASE=alarm make -C alarm --no-print-directory -f "$$NETWORK/examples/sharing/tap.mk" run
	        if test "$(CLOCK_TOKEN)" = 1; then
	            if cmp -s streams/reply alarm/streams/reply; then echo 'Token unexpectedly repeated' >&2; exit 1; fi
	            for refusal in malformed zero partial absent; do
	                mkdir "$$refusal"
	                cp -a esp "$$refusal/"
	                TOKEN_CASE="$$refusal" SNTP_CASE=observed make -C "$$refusal" --no-print-directory -f "$$NETWORK/examples/sharing/tap.mk" run
	            done
	        fi
	    elif test "$(MDNS)" = 1; then
	        mkdir alternate
	        cp -a esp alternate/
	        MDNS_CASE=alternate make -C alternate --no-print-directory -f "$$NETWORK/examples/sharing/tap.mk" run
	    fi
	    exit 0
	fi
	for mode in "$${modes[@]}"; do
	    answer=10.0.2.2
	    if test "$$mode" = refused || test "$$mode" = denied; then answer=10.0.2.9; fi
	    ANSWER="$$answer" MODE="$$mode" unshare --user --map-root-user --net bash <<'NETNS'
	set -eu
	export LC_ALL=C
	ip link set lo up
	# This network namespace contains only the synthetic peers and QEMU.
	case "$$MODE" in
	    recover|denied|silent)
	        export XTABLES_LOCKFILE="$$PWD/xtables.lock"
	        rule=(-i lo -p udp -s 127.0.0.1 --sport 53 -d 127.0.0.1)
	        if test "$$MODE" != silent; then rule+=(-m statistic --mode nth --every 3 --packet 0); fi
	        iptables -A INPUT "$${rule[@]}" -j DROP;;
	    dropped)
	        export XTABLES_LOCKFILE="$$PWD/xtables.lock"
	        iptables -A INPUT -i lo -p tcp -s 127.0.0.1 --sport 18181 -d 127.0.0.1 \
	            --tcp-flags SYN,ACK SYN,ACK -m statistic --mode nth --every 16 --packet 0 -j DROP;;
	esac
	: >dns.log
	: >http.log
	LD_LIBRARY_PATH="$${DNS_LIB:-$${LD_LIBRARY_PATH:-}}" "$$DNSMASQ" \
	    --no-daemon --conf-file=/dev/null --no-resolv --no-hosts --log-queries \
	    --log-facility=- --pid-file= --bind-interfaces --listen-address=127.0.0.1 \
	    --port=53 --address=/omega.invalid/"$$ANSWER" --local-ttl=60 >dns.log 2>&1 &
	dns=$$!
	trap 'kill "$$dns" 2>/dev/null || true' EXIT
	if test "$(GUEST)" != cathedral; then
	    mkdir "$$MODE"
	    make -C "$$MODE" --no-print-directory -f "$$NETWORK/examples/$(GUEST)/peer.mk" prepare
	    # The user namespace maps only the invoking uid, as root.
	    timeout 130 "$$NGINX_BIN" -g 'user root;' -p "$$PWD/$$MODE/" -e stderr -c "$$NETWORK/examples/$(GUEST)/nginx.conf" >http.log 2>&1 &
	else
	    peer=("$$PEER")
	    if test "$$MODE" = altered; then peer+=(--alter); fi
	    timeout 130 "$${peer[@]}" >http.log 2>&1 &
	fi
	web=$$!
	trap 'kill "$$dns" "$$web" 2>/dev/null || true' EXIT
	web_ready() {
	    if test "$(GUEST)" != cathedral; then test -s "$$MODE/nginx.pid"
	    else grep -q 'HTTP peer ready' http.log
	    fi
	}
	for _ in {1..50}; do
	    if web_ready && grep -q 'started' dns.log; then break; fi
	    sleep .1
	done
	kill -0 "$$dns" "$$web" || { cat dns.log http.log; exit 1; }
	web_ready
	grep -q 'started' dns.log
	: >serial.log
	timeout 110 "$$QEMU" \
	    -machine q35 -cpu Haswell -accel tcg -smp 1 -m 256 -bios "$$OVMF" \
	    -drive format=raw,snapshot=on,file=fat:esp \
	    -netdev user,id=lab,restrict=off,ipv6=off \
	    -device virtio-net-pci,netdev=lab,addr=19.0,disable-modern=on,disable-legacy=off,romfile=,mac=52:54:00:12:34:56 \
	    -object filter-dump,id=capture,netdev=lab,file=guest.pcap \
	    -monitor none -display none -serial file:serial.log -no-reboot </dev/null >qemu.log 2>&1 &
	job=$$!
	while kill -0 "$$job" 2>/dev/null && ! grep -aq 'Cathedral kernel: user bundle exited' serial.log; do sleep .25; done
	kill "$$job" 2>/dev/null || true
	wait "$$job" || true
	tail -22 serial.log
	test -s guest.pcap
	grep -Fq 'query[A] omega.invalid' dns.log
	grep -Fq "omega.invalid is $$ANSWER" dns.log
	grep -aq 'Cathedral kernel: user bundle exited ok' serial.log
	grep -aq 'Network supervisor has no device' serial.log
	if test "$(GUEST)" = chromatic; then test "$$(grep -ac 'Chromatic origin and URL verified' serial.log)" = 1; fi
	grep -aq 'Network DHCP lease and ARP probes verified' serial.log
	if test "$(GUEST)" != cathedral; then
	    kill -0 "$$web"
	fi
	case "$$MODE" in
	    recover|denied|silent)
	        iptables -nvxL INPUT >"$$MODE-drops.log"
	        expected=1
	        if test "$$MODE" = silent; then expected=3; fi
	        test "$$(awk '$$3 == "DROP" {print $$1}' "$$MODE-drops.log")" = "$$expected"
	        test "$$(grep -ac 'Network DNS question retransmitted' serial.log)" = "$$((expected == 3 ? 2 : 1))";;
	    *) if grep -aq 'Network DNS question retransmitted' serial.log; then exit 1; fi;;
	esac
	if test "$(GUEST)" = sharing; then
	    : # Verified by examples/sharing/peer.mk after boot.
	elif test "$(GUEST)" = concurrent; then
	    if test "$$MODE" = dropped; then iptables -nvxL INPUT >dropped-drops.log; fi
	elif test "$$MODE" = silent; then
	    grep -aq 'Network DNS deadline reached and socket released' serial.log
	    grep -aq 'Cathedral kernel: initial program stopped: Returned(13)' serial.log
	    if grep -aq 'Network closed flow denied' serial.log; then exit 1; fi
	    kill -0 "$$web"
	elif test "$$MODE" = refused || test "$$MODE" = denied; then
	    test "$$(grep -ac 'Network closed flow denied' serial.log)" = 1
	    grep -aq 'Network DNS destination refused' serial.log
	    grep -aq 'Cathedral kernel: initial program stopped: Returned(12)' serial.log
	    kill -0 "$$web"
	else
	    case "$(GUEST),$$MODE" in
	        cathedral,*|chromatic,foreign|chromatic,broad|events,media|events,unsafe) count=1;;
	        chromatic,offorigin) count=2;;
	        chromatic,duplicate|events,allowed) count=3;;
	        chromatic,mismatch) count=4;;
	        chromatic,allowed|chromatic,altered) count=5;;
	        *) exit 1;;
	    esac
	    if test "$(GUEST)" = chromatic && test "$$count" -gt 1; then
	        grep -aq 'Chromatic redirect and cookie admitted' serial.log
	    fi
	    test "$$(grep -ac 'Network closed flow denied' serial.log)" = "$$((count + 1))"
	    test "$$(grep -ac 'Network stale page dropped' serial.log)" = "$$count"
	    test "$$(grep -ac 'Network TCP recovered omitted GET' serial.log)" = "$$count"
	    grep -aq 'Network DNS A answer matched' serial.log
	    if test "$$MODE" = allowed || test "$$MODE" = recover || test "$$MODE" = altered; then grep -aq 'Network socket accounts and broker grants released' serial.log; fi
	    if test "$(GUEST)" = cathedral; then
	        wait "$$web"
	        trap 'kill "$$dns" 2>/dev/null || true' EXIT
	        if test "$$MODE" = altered; then grep -q 'Sent 8192 bytes with changed last byte' http.log
	        else grep -q 'Received GET /stream and sent 8192 bytes' http.log
	        fi
	    fi
	    if test "$$count" = 5; then grep -aq 'Chromatic stylesheet revalidated' serial.log; fi
	    case "$$MODE" in
	        media|unsafe)
	            grep -aq 'Cathedral kernel: initial program stopped: Returned(15)' serial.log
	            if grep -aq 'EventSource retry scheduled' serial.log; then exit 1; fi
	            if test "$$MODE" = media; then
	                grep -aq 'EventSource media type refused' serial.log
	                if grep -aq 'EventSource first event' serial.log; then exit 1; fi
	            else
	                grep -aq 'EventSource first event before response completion' serial.log
	                grep -aq 'EventSource resume ID refused' serial.log
	            fi;;
	        mismatch)
	            grep -aq 'Chromatic stylesheet validation refused' serial.log
	            grep -aq 'Cathedral kernel: initial program stopped: Returned(13)' serial.log
	            if grep -aq 'Chromatic stylesheet revalidated' serial.log; then exit 1; fi;;
	        foreign|broad)
	            grep -aq 'Chromatic redirect or cookie refused' serial.log
	            grep -aq 'Cathedral kernel: initial program stopped: Returned(15)' serial.log;;
	        duplicate)
	            grep -aq 'Network HTTP media type refused' serial.log
	            grep -aq 'Cathedral kernel: initial program stopped: Returned(13)' serial.log;;
	        offorigin)
	            grep -aq 'Chromatic document links refused' serial.log
	            grep -aq 'Cathedral kernel: initial program stopped: Returned(15)' serial.log;;
	        altered)
	            grep -aq 'Network HTTP content refused' serial.log
	            grep -aq 'Cathedral kernel: initial program stopped: Returned(14)' serial.log;;
	        allowed|recover)
	            if test "$(GUEST)" = events; then
	                grep -aq 'EventSource first event before response completion' serial.log
	                test "$$(grep -ac 'EventSource retry scheduled' serial.log)" = 2
	                grep -aq 'EventSource stopped on 204' serial.log
	            elif test "$(GUEST)" = chromatic; then grep -aq 'Chromatic document, stylesheet and badge verified' serial.log
	            else grep -aq 'Network HTTP 8192-byte response verified' serial.log
	            fi
	            grep -aq 'Cathedral network: verified' serial.log
	            grep -aq 'Cathedral kernel: initial program stopped: Returned(0)' serial.log;;
	    esac
	fi
	if test "$$MODE" != allowed && test "$$MODE" != stream && test "$$MODE" != recover && test "$$MODE" != dropped && grep -aq 'Cathedral network: verified' serial.log; then exit 1; fi
	mv guest.pcap "$$MODE.pcap"
	cp serial.log "$$MODE.log"
	for log in dns http qemu; do mv "$$log.log" "$$MODE-$$log.log"; done
	NETNS
	    case "$$mode" in
	        recover|denied|silent) MODE="$$mode" make --no-print-directory -f "$$NETWORK/examples/cathedral/loss.mk" verify;;
	    esac
	    if test "$(GUEST)" != cathedral; then
	        MODE="$$mode" make -C "$$mode" --no-print-directory -f "$$NETWORK/examples/$(GUEST)/peer.mk" verify
	    fi
	done
	timeout 10 "$$NETWORK/build/inspect/inspect" refused.pcap --where tcp </dev/null >denied.jsonl
	test ! -s denied.jsonl
	if test "$(GUEST)" = events; then echo "PASS: incremental SSE, resumed twice and stopped on 204 (0), rejected DNS (12), duplicate type and unsafe ID (15)"
	elif test "$(GUEST)" = sharing; then echo "PASS: shared EventSource under pressure, independent guest readers, DNS refusal, cancellation, credit deadline, stale ACK and disconnect"
	elif test "$(GUEST)" = concurrent; then echo "PASS: concurrent HTTP under loss (0), rejected DNS (12), bad body (14), cancelled slow transfer (16)"
	else echo "PASS: verified HTTP (0), rejected DNS (12), rejected body (14)"
	fi
	if test "$(GUEST)" = chromatic; then echo "PASS: rejected duplicate media type or changed validator (13), foreign URLs and broad cookie scope (15), nginx and TShark verified"; fi
	if test "$(DNS_LOSS)" = 1; then echo "PASS: one DNS reply lost before allowed (0) and refused (12), all three replies lost (13)"; fi
	echo "Captures and logs: $$dir"
