# Invoke from the Network root. Only stage takes an existing disposable
# Cathedral worktree. The ordinary check never touches its source checkout.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
.DEFAULT_GOAL := check
OMEGA ?= omega
CATHEDRAL ?= ../Cathedral
NETWORK := $(CURDIR)
SAMPLE := examples/cathedral
GUEST ?= cathedral
IP_VERSION ?= 4
RELOAD ?= 0
REDIRECTS ?= 0
ACCEPT ?= 0
DATAGRAM ?= 0
MQTT ?= 0
SNTP ?= 0
IDLE ?= 0
TAIL ?= 0
CHAT ?= 0
DIRECT_CHAT ?= 0
DIRECT_HTTP ?= 0
ifneq ($(DIRECT_CHAT),0)
ifneq ($(CHAT):$(DIRECT_CHAT),1:1)
$(error Use DIRECT_CHAT=1 only with GUEST=streams DATAGRAM=1 CHAT=1)
endif
endif
ifneq ($(DIRECT_HTTP),0)
ifneq ($(GUEST):$(DIRECT_HTTP):$(CHAT):$(DATAGRAM):$(TAIL):$(IDLE):$(ACCEPT):$(SNTP):$(MQTT),streams:1:0:0:0:0:0:0:0)
$(error Use DIRECT_HTTP=1 only with GUEST=streams and no other stream profile)
endif
endif
ifneq ($(DIRECT_HTTP):$(DIRECT_CHAT),0:0)
ifneq ($(filter tap smoke,$(MAKECMDGOALS)),)
$(error Direct guests use the isolated pair runner, not TAP or user-mode networking)
endif
endif
WORKERS ?= none
ifneq ($(WORKERS),none)
ifneq ($(GUEST):$(DATAGRAM):$(CHAT),streams:1:0)
$(error Use WORKERS=both or WORKERS=cancel with GUEST=streams DATAGRAM=1)
endif
ifneq ($(WORKERS),both)
ifneq ($(WORKERS),cancel)
$(error Expected WORKERS=both or WORKERS=cancel)
endif
endif
endif
ifneq ($(CHAT),0)
ifneq ($(GUEST):$(DATAGRAM):$(CHAT),streams:1:1)
$(error Select CHAT=1 with GUEST=streams DATAGRAM=1)
endif
CHAT_MODEL := source/distribution/applications/chat/app
endif
ifneq ($(TAIL),0)
ifneq ($(GUEST):$(TAIL):$(IDLE):$(ACCEPT):$(DATAGRAM):$(MQTT):$(SNTP),streams:1:0:0:0:0:0)
$(error Select TAIL=1 only with GUEST=streams and no other stream profile)
endif
endif
ifneq ($(IDLE),0)
ifneq ($(GUEST):$(IDLE):$(ACCEPT):$(DATAGRAM):$(MQTT):$(SNTP),streams:1:0:0:0:0)
$(error Select IDLE=1 only with GUEST=streams and no other stream profile)
endif
endif
CLOCK_TOKEN ?= 0
ifneq ($(CLOCK_TOKEN),0)
ifneq ($(SNTP):$(CLOCK_TOKEN),1:1)
$(error Select CLOCK_TOKEN=1 only with GUEST=streams SNTP=1)
endif
endif
ifneq ($(SNTP),0)
ifneq ($(GUEST):$(SNTP):$(ACCEPT):$(DATAGRAM):$(MQTT),streams:1:0:0:0)
$(error Select SNTP=1 only with GUEST=streams and no other stream profile)
endif
endif
MDNS ?= 0
ifneq ($(MDNS),0)
ifneq ($(MQTT):$(MDNS),1:1)
$(error Select MDNS=1 only with GUEST=streams and MQTT=1)
endif
endif
ifneq ($(MQTT),0)
ifneq ($(GUEST):$(MQTT):$(ACCEPT):$(DATAGRAM),streams:1:0:0)
$(error Select MQTT=1 only with GUEST=streams and no other stream profile)
endif
endif
ifneq ($(DATAGRAM),0)
ifneq ($(GUEST):$(DATAGRAM):$(ACCEPT),streams:1:0)
$(error Select DATAGRAM=1 only with GUEST=streams and ACCEPT=0)
endif
endif
ifneq ($(ACCEPT),0)
ifneq ($(GUEST):$(ACCEPT),streams:1)
$(error Select ACCEPT=1 only with GUEST=streams)
endif
endif
SERVICE ?= 0
REFUSALS ?= 0
ORIGIN_TLS ?= 0
ifneq ($(ORIGIN_TLS),0)
ifneq ($(SERVICE):$(ORIGIN_TLS):$(REFUSALS),1:1:0)
$(error Select ORIGIN_TLS=1 only with SERVICE=1 and REFUSALS=0)
endif
endif
ifneq ($(REFUSALS),0)
ifneq ($(SERVICE):$(REFUSALS),1:1)
$(error Select REFUSALS=1 only with SERVICE=1)
endif
endif
DNS_TCP ?= 0
DNS_TTL ?= 0
UPLOAD ?= 0
DOWNLOAD ?= 0
PATH_MSS ?= 0
RESUME ?= 0
ifneq ($(RESUME),0)
ifneq ($(GUEST):$(DOWNLOAD):$(PATH_MSS):$(RESUME),resources:1:1:1)
$(error Select RESUME=1 only with GUEST=resources DOWNLOAD=1 PATH_MSS=1)
endif
endif
ifneq ($(PATH_MSS),0)
ifneq ($(GUEST):$(DOWNLOAD):$(PATH_MSS),resources:1:1)
$(error Select PATH_MSS=1 only with GUEST=resources DOWNLOAD=1)
endif
endif
ifneq ($(DOWNLOAD),0)
ifneq ($(GUEST):$(DOWNLOAD):$(SERVICE):$(UPLOAD):$(DNS_TCP):$(DNS_TTL),resources:1:0:0:0:0)
$(error Select DOWNLOAD=1 only with GUEST=resources and no other resource profile)
endif
endif
ifneq ($(SERVICE),0)
ifneq ($(GUEST):$(SERVICE):$(UPLOAD):$(DNS_TCP):$(DNS_TTL),resources:1:0:0:0)
$(error Select SERVICE=1 only with GUEST=resources and no other resource profile)
endif
endif
ifneq ($(UPLOAD),0)
ifneq ($(GUEST):$(UPLOAD):$(DNS_TCP):$(DNS_TTL),resources:1:0:0)
$(error Select UPLOAD=1 only with GUEST=resources and the default DNS policy)
endif
endif
ifneq ($(DNS_TTL),0)
ifneq ($(GUEST):$(DNS_TTL):$(DNS_TCP),resources:1:0)
$(error Select DNS_TTL=1 only with GUEST=resources and DNS_TCP=0)
endif
endif
ifneq ($(DNS_TCP),0)
ifneq ($(GUEST):$(DNS_TCP),resources:1)
$(error Select DNS_TCP=1 only with GUEST=resources)
endif
endif
RESET_ON_CLOSE ?= 0
ifneq ($(RESET_ON_CLOSE),0)
ifneq ($(GUEST):$(RESET_ON_CLOSE):$(REDIRECTS):$(RELOAD),gallery:1:0:0)
$(error Select RESET_ON_CLOSE=1 only with the original GUEST=gallery)
endif
endif
ifneq ($(REDIRECTS),0)
ifneq ($(GUEST):$(REDIRECTS):$(RELOAD),gallery:1:0)
$(error Select REDIRECTS=1 only with GUEST=gallery and RELOAD=0)
endif
endif
ifneq ($(RELOAD),0)
ifneq ($(GUEST),gallery)
$(error RELOAD=1 requires GUEST=gallery)
endif
ifneq ($(RELOAD),1)
$(error Expected RELOAD=0 or RELOAD=1)
endif
endif
ifeq ($(IP_VERSION),6)
ifeq ($(filter sharing listening streams resources gallery,$(GUEST)),)
$(error IP_VERSION=6 requires GUEST=sharing, GUEST=streams, GUEST=gallery, GUEST=resources or GUEST=listening)
endif
ifneq ($(filter smoke,$(MAKECMDGOALS)),)
$(error Use tap for the IPv6 guest)
endif
else ifneq ($(IP_VERSION),4)
$(error Select either IP_VERSION=4 or IP_VERSION=6)
endif
CHROMATIC_REV := 7ac471bea50a08e12631ebc7dc66afb68a756626250dd72df65a624a455e0213
ifeq ($(filter cathedral concurrent chromatic events sharing listening streams resources gallery,$(GUEST)),)
$(error Expected GUEST=cathedral, GUEST=chromatic, GUEST=concurrent, GUEST=sharing, GUEST=streams, GUEST=gallery, GUEST=resources, GUEST=listening or GUEST=events)
endif
ifneq ($(words $(GUEST)),1)
$(error Select exactly one guest)
endif
ifneq ($(filter listening streams resources gallery,$(GUEST)),)
ifneq ($(filter smoke,$(MAKECMDGOALS)),)
$(error Use tap for this guest)
endif
endif
PACKAGE := source/distribution/lab/network/Network/examples/$(GUEST)

define stage_archive
	git -C "$$tmp" init -q
	git -C "$$tmp" add -f .
	tree=$$(git -C "$$tmp" write-tree)
	snapshot=$$(git -C "$$tmp" -c user.name=Network -c user.email=stage@network.invalid -c commit.gpgsign=false commit-tree "$$tree" -m 'Disposable source archive')
	git -C "$$tmp" update-ref --no-deref HEAD "$$snapshot"
	$(MAKE) --no-print-directory -f $(SAMPLE)/Makefile stage APP="$$tmp"
endef

define prepare_source
	tmp=$$(mktemp -d)
	trap 'rm -rf -- "$$tmp"' EXIT
	git -C "$(CATHEDRAL)" archive HEAD -- source/platform/{contracts/{network,reference},drivers/virtio-net,libraries/{network,user-runtime},services/network} $(CHAT_MODEL) | tar -xC "$$tmp"
	$(stage_archive)
endef

# Compile each guest entry on a fresh staged source tree. Compare
# the two pure packages once across the matrix.
.PHONY: check-browser browser-entry
check-browser:
	$(MAKE) --no-print-directory -f $(SAMPLE)/Makefile browser-entry GUEST=chromatic IP_VERSION=4 RELOAD=0 REDIRECTS=0 RESET_ON_CLOSE=0
	$(MAKE) --no-print-directory -f $(SAMPLE)/Makefile browser-entry GUEST=gallery IP_VERSION=4 RELOAD=0 REDIRECTS=0 RESET_ON_CLOSE=1
	$(MAKE) --no-print-directory -f $(SAMPLE)/Makefile browser-entry GUEST=gallery IP_VERSION=6 RELOAD=1 REDIRECTS=0 RESET_ON_CLOSE=0
	$(MAKE) --no-print-directory -f $(SAMPLE)/Makefile browser-entry GUEST=gallery IP_VERSION=6 RELOAD=0 REDIRECTS=1 RESET_ON_CLOSE=0

browser-entry:
	@$(prepare_source)
	case "$(GUEST)" in
	    chromatic)
	        library=libcathedral_navigation_lab.so
	        timeout 240 "$(OMEGA)" build --compare-tests --build-dir "$$tmp/build/navigation" "$$tmp/$(PACKAGE)/navigation/build.omg" </dev/null;;
	    gallery)
	        library=libcathedral_gallery.so
	        if test "$(RELOAD)" = 1; then
	            timeout 240 "$(OMEGA)" build --compare-tests --build-dir "$$tmp/build/private" "$$tmp/$(PACKAGE)/reload/build.omg" </dev/null
	        fi;;
	    *) exit 1;;
	esac
	timeout 240 "$(OMEGA)" build --target linux_x86_64 --build-dir "$$tmp/build/entry" "$$tmp/$(PACKAGE)/build.omg" </dev/null
	readelf --wide --dyn-syms "$$tmp/build/entry/$$library" | awk '$$4=="FUNC" && $$5=="GLOBAL" && $$7!="UND" && $$8=="omega_app_step" {entries++} END {exit entries!=1}'

.PHONY: check stage replay smoke
check:
	@$(prepare_source)
	if test "$(CLOCK_TOKEN)" = 1; then
	    timeout 180 "$(OMEGA)" build --target linux_x86_64 --build-dir "$$tmp/build/public-token" examples/streams/sntp/token/build.omg </dev/null
	    $(MAKE) --no-print-directory -f examples/streams/sntp/token/peer.mk check DIR="$$tmp/build/public-token"
	elif test "$(DATAGRAM)" = 1; then
	    timeout 180 "$(OMEGA)" build --target linux_x86_64 --build-dir "$$tmp/build/datagram-peer" examples/streams/datagrams/peer/build.omg </dev/null
	fi
	timeout 240 "$(OMEGA)" build --compare-tests --build-dir "$$tmp/build/questions" "$$tmp/source/distribution/lab/network/Network/examples/cathedral/service/build.omg" </dev/null
	if test -n "$(filter streams resources gallery,$(GUEST))"; then
	    timeout 180 "$(OMEGA)" build --compare-tests --build-dir "$$tmp/build/streams" "$$tmp/source/distribution/lab/network/Network/integrations/cathedral/streams/build.omg" </dev/null
	    if test "$(SNTP)" = 1; then
	        for package in protocols clients; do
	            timeout 180 "$(OMEGA)" build --compare-tests --build-dir "$$tmp/build/$$package-ntp" "$$tmp/source/distribution/lab/network/Network/$$package/ntp/build.omg" </dev/null
	        done
	    elif test "$(MQTT)" = 1; then
	        for package in protocols clients; do
	            timeout 180 "$(OMEGA)" build --compare-tests --build-dir "$$tmp/build/$$package-mqtt" "$$tmp/source/distribution/lab/network/Network/$$package/mqtt/build.omg" </dev/null
	        done
	    elif test -n "$(filter resources gallery,$(GUEST))"; then
	        timeout 150 "$(OMEGA)" build --compare-tests --build-dir "$$tmp/build/http" "$$tmp/source/distribution/lab/network/Network/clients/http/build.omg" </dev/null
	    fi
	elif test "$(GUEST)" = sharing; then
	    timeout 120 "$(OMEGA)" build --compare-tests --build-dir "$$tmp/build/credit" "$$tmp/$(PACKAGE)/control/build.omg" </dev/null
	fi
	if test -n "$(filter chromatic gallery,$(GUEST))"; then
	    timeout 240 "$(OMEGA)" build --compare-tests --build-dir "$$tmp/build/navigation" "$$tmp/source/distribution/lab/network/Network/examples/chromatic/navigation/build.omg" </dev/null
	fi
	if test "$(RELOAD)" = 1; then
	    timeout 240 "$(OMEGA)" build --compare-tests --build-dir "$$tmp/build/private" "$$tmp/$(PACKAGE)/reload/build.omg" </dev/null
	fi
	timeout 180 "$(OMEGA)" --check --verify --target linux_x86_64 "$$tmp/$(PACKAGE)/build.omg" </dev/null

stage:
	@test -n "$(APP)"
	NETWORK="$(NETWORK)"
	cd -P -- "$(APP)"
	root=$$(git rev-parse --show-toplevel)
	test "$$root" = "$$PWD"
	git rev-parse --verify 'HEAD^{commit}' >/dev/null
	if git symbolic-ref -q HEAD >/dev/null; then
	    echo 'Use a detached disposable Cathedral worktree' >&2
	    exit 1
	else
	    test $$? -eq 1
	fi
	stage=source/distribution/lab/network/Network
	test ! -e "$$stage" && test ! -L "$$stage" || exit 1
	test "$$(realpath -m -- "$$stage")" = "$$root/$$stage"
	runtime=source/platform/libraries/user-runtime
	paths=(source/platform/drivers/virtio-net/driver.omg
	       "$$runtime"/{kernel,time,task/main,arch/x86_64/calling,arch/aarch64/calling,arch/aarch64/kernel}.omg
	       source/platform/contracts/network/control.omg
	       source/platform/services/network/{account,binding,grants,service,ipc/page,ipc/conversation}.omg)
	git ls-files --error-unmatch -- "$${paths[@]}" >/dev/null
	git diff --cached --quiet HEAD -- "$${paths[@]}" "$$stage"
	git diff --quiet -- "$${paths[@]}" "$$stage"
	for path in "$${paths[@]}"; do
	    test -f "$$path"
	    test "$$(realpath -- "$$path")" = "$$root/$$path"
	    git show "HEAD:$$path" | cmp - "$$path"
	done
	if test -n "$(filter chromatic gallery,$(GUEST))"; then
	    test "$$(git -C "$$NETWORK/../Chromatic" rev-parse HEAD)" = "$(CHROMATIC_REV)" || {
	        echo "Use the sibling Chromatic revision $(CHROMATIC_REV)" >&2
	        exit 1
	    }
	fi
	for dependency in core/internet protocols/{ethernet,arp,ipv4,ipv6,icmp,udp,tcp,dhcp,ndp,dns,http} clients/{dhcp,dns} stack/endpoints/tcp_window stack/{configuration,neighbor,pmtu,routing,transport,sockets} integrations/cathedral examples/cathedral examples/cathedral/service; do
	    mkdir -p "$$stage/$$dependency"
	    cp "$$NETWORK/$$dependency/"*.omg "$$stage/$$dependency/"
	done
	sed -i 's|\.\./\.\./\.\./Cathedral/source/|../../../../../../|g' "$$stage"/{examples/cathedral,examples/cathedral/service,integrations/cathedral}/build.omg
	if test -n "$(filter concurrent sharing listening streams resources gallery,$(GUEST))"; then
	    if test -n "$(filter streams resources gallery,$(GUEST))"; then
	        if test -n "$(filter resources gallery,$(GUEST))"; then
	            for dependency in protocols/url clients/http integrations/cathedral/http examples/resources/service; do
	                mkdir -p "$$stage/$$dependency"
	                cp "$$NETWORK/$$dependency/"*.omg "$$stage/$$dependency/"
	            done
	            sed -i 's|\.\./\.\./\.\./Cathedral/source/|../../../../../../|g' "$$stage"/{integrations/cathedral/http,examples/resources/service}/build.omg
	        fi
	        dependency=integrations/cathedral/streams
	        mkdir -p "$$stage/$$dependency"
	        cp "$$NETWORK/$$dependency/"*.omg "$$stage/$$dependency/"
	        sed -i 's|\.\./\.\./\.\./Cathedral/source/|../../../../../../|g' "$$stage/$$dependency/build.omg"
	    elif test "$(GUEST)" = sharing; then
	        for dependency in clients/eventsource protocols/sse examples/events/subscription examples/sharing/control; do
	            mkdir -p "$$stage/$$dependency"
	            cp "$$NETWORK/$$dependency/"*.omg "$$stage/$$dependency/"
	        done
	    fi
	    mkdir -p "$$stage/examples/$(GUEST)"
	    cp "$$NETWORK/examples/$(GUEST)/"*.omg "$$stage/examples/$(GUEST)/"
	    sed -i 's|\.\./\.\./\.\./Cathedral/source/|../../../../../../|g' "$$stage/examples/$(GUEST)/build.omg"
	    if test "$(IP_VERSION)" = 6; then
	        # Select the reviewed IPv6 entry. Keep the exported ELF symbol.
	        build="$$stage/examples/$(GUEST)/build.omg"
	        grep -Fq '<|main|::omega_app_step>' "$$build"
	        sed -i 's/<|main|::omega_app_step>/<|main|::omega_app_step6>/' "$$build"
	        grep -Fq '<|main|::omega_app_step6>' "$$build"
	    fi
	fi
	if test "$(SERVICE)" = 1; then
	    entry="$$stage/examples/resources/main.omg"
	    sed -i 's/^use {resource_service}\/costs.omg;$$/use launch.omg;/;s/|costs|::run(/|launch|::run(/' "$$entry"
	    grep -Fxq 'use launch.omg;' "$$entry"
	    test "$$(grep -Fc '|launch|::run(' "$$entry")" = 2
	    if test "$(REFUSALS)" = 1; then
	        source="$$stage/examples/resources/launch.omg"
	        sed -i 's/^use lookup.omg;$$/use refusal.omg as lookup;/;s/|dispatch|::run(/|dispatch|::run_refusals(/' "$$source"
	        grep -Fxq 'use refusal.omg as lookup;' "$$source"
	        grep -Fq '|dispatch|::run_refusals(' "$$source"
	    fi
	elif test "$(DOWNLOAD)" = 1; then
	    entry="$$stage/examples/resources/main.omg"
	    sed -i 's/^use consumer.omg;$$/use download.omg as consumer;/;s/|provider|::run(/|provider|::run_with_reset(/' "$$entry"
	    grep -Fxq 'use download.omg as consumer;' "$$entry"
	    grep -Fq '|provider|::run_with_reset(' "$$entry"
	    if test "$(PATH_MSS)" = 1; then
	        sed -i 's/|provider|::run_with_reset(/|provider|::run_with_path_mss(/' "$$entry"
	        grep -Fq '|provider|::run_with_path_mss(' "$$entry"
	        if test "$(RESUME)" = 1; then
	            sed -i 's/^use download.omg as consumer;$$/use resume.omg as consumer;/;s/|provider|::run_with_path_mss(/|provider|::run_with_resume(/' "$$entry"
	            grep -Fxq 'use resume.omg as consumer;' "$$entry"
	            grep -Fq '|provider|::run_with_resume(' "$$entry"
	        fi
	    fi
	elif test "$(UPLOAD)" = 1; then
	    entry="$$stage/examples/resources/main.omg"
	    sed -i 's/^use consumer.omg;$$/use upload.omg as consumer;/;s/|provider|::run(/|provider|::run_with_upload(/' "$$entry"
	    grep -Fxq 'use upload.omg as consumer;' "$$entry"
	    grep -Fq '|provider|::run_with_upload(' "$$entry"
	elif test "$(DNS_TTL)" = 1; then
	    entry="$$stage/examples/resources/main.omg"
	    sed -i 's/^use consumer.omg;$$/use renewal.omg as consumer;/;s/|provider|::run(/|provider|::run_with_renewals(/' "$$entry"
	    grep -Fxq 'use renewal.omg as consumer;' "$$entry"
	    grep -Fq '|provider|::run_with_renewals(' "$$entry"
	    if test "$(IP_VERSION)" = 6; then
	        source="$$stage/examples/resources/renewal.omg"
	        sed -i 's/^const IPV6: bool8 = false;$$/const IPV6: bool8 = true;/' "$$source"
	        grep -Fxq 'const IPV6: bool8 = true;' "$$source"
	    fi
	elif test "$(DNS_TCP)" = 1; then
	    entry="$$stage/examples/resources/main.omg"
	    grep -Fq '|provider|::run(' "$$entry"
	    sed -i 's/|provider|::run(/|provider|::run_with_dns_tcp(/' "$$entry"
	    grep -Fq '|provider|::run_with_dns_tcp(' "$$entry"
	fi
	if test "$(TAIL)" = 1; then
	    profile="$$stage/examples/streams/settings.omg"
	    sed -i 's/^public const TAIL: bool8 = false;$$/public const TAIL: bool8 = true;/' "$$profile"
	    grep -Fxq 'public const TAIL: bool8 = true;' "$$profile"
	elif test "$(IDLE)" = 1; then
	    profile="$$stage/examples/streams/settings.omg"
	    sed -i 's/^public const IDLE: bool8 = false;$$/public const IDLE: bool8 = true;/' "$$profile"
	    grep -Fxq 'public const IDLE: bool8 = true;' "$$profile"
	elif test "$(SNTP)" = 1; then
	    for dependency in clients/ntp protocols/ntp; do
	        mkdir -p "$$stage/$$dependency"
	        cp "$$NETWORK/$$dependency/"*.omg "$$stage/$$dependency/"
	    done
	    entry="$$stage/examples/streams/main.omg"
	    sed -i 's|^use provider.omg;$$|use datagram_provider.omg as provider;|;s|^use consumer.omg;$$|use sntp.omg as consumer;|' "$$entry"
	    grep -Fxq 'use datagram_provider.omg as provider;' "$$entry"
	    grep -Fxq 'use sntp.omg as consumer;' "$$entry"
	    sed -i 's/|provider|::run(/|provider|::run_with_clock(/' "$$entry"
	    grep -Fq '|provider|::run_with_clock(' "$$entry"
	    if test "$(CLOCK_TOKEN)" = 1; then
	        mkdir -p "$$stage/examples/streams/sntp"
	        cp "$$NETWORK/examples/streams/sntp/"*.omg "$$stage/examples/streams/sntp/"
	        sed -i 's|use sntp.omg as consumer;|use sntp/handoff.omg as consumer;|;s/|tasks|::dispatch(/|consumer|::dispatch(/;s/|provider|::run_with_clock(/|provider|::run_with_token(/' "$$entry"
	        grep -Fxq 'use sntp/handoff.omg as consumer;' "$$entry"
	        test "$$(grep -Fc '|consumer|::dispatch(' "$$entry")" = 2
	        grep -Fq '|provider|::run_with_token(' "$$entry"
	    fi
	    build="$$stage/examples/streams/build.omg"
	    sed -i "/location: \"..\\/..\\/protocols\\/dns\"/a\\    _ = |dependency|::add(builder, |dependency|::from_source(Source::Path { location: \"../../clients/ntp\" }));" "$$build"
	    grep -Fq "location: \"../../clients/ntp\"" "$$build"
	elif test "$(MQTT)" = 1; then
	    for dependency in clients/mqtt protocols/mqtt protocols/mqtt/v5 examples/streams/mqtt; do
	        mkdir -p "$$stage/$$dependency"
	        cp "$$NETWORK/$$dependency/"*.omg "$$stage/$$dependency/"
	    done
	    if test "$(MDNS)" = 1; then
	        provider="$$stage/examples/streams/mqtt/provider.omg"
	        sed -i 's/^const MDNS: bool8 = false;$$/const MDNS: bool8 = true;/' "$$provider"
	        grep -Fxq 'const MDNS: bool8 = true;' "$$provider"
	    fi
	    entry="$$stage/examples/streams/main.omg"
	    sed -i 's|^use provider.omg;$$|use mqtt/provider.omg as provider;|;s|^use consumer.omg;$$|use mqtt/client.omg as consumer;|' "$$entry"
	    grep -Fxq 'use mqtt/provider.omg as provider;' "$$entry"
	    grep -Fxq 'use mqtt/client.omg as consumer;' "$$entry"
	    build="$$stage/examples/streams/build.omg"
	    for dependency in clients/mqtt protocols/mqtt; do
	        sed -i "/location: \"..\\/..\\/protocols\\/dns\"/a\\    _ = |dependency|::add(builder, |dependency|::from_source(Source::Path { location: \"../../$$dependency\" }));" "$$build"
	        grep -Fq "location: \"../../$$dependency\"" "$$build"
	    done
	elif test "$(WORKERS)" != none; then
	    workers="$$stage/examples/streams/workers"
	    mkdir "$$workers"
	    cp "$$NETWORK/examples/streams/workers/"*.omg "$$workers/"
	    build="$$stage/examples/streams/build.omg"
	    sed -i 's|^use main.omg;$$|use workers/main.omg as main;|; /use {cathedral_fetch}\/tasks.omg;/d; /Build::select_provider::<|tasks|::Applications/d' "$$build"
	    grep -Fxq 'use workers/main.omg as main;' "$$build"
	    if test "$(WORKERS)" = cancel; then
	        sed -i 's/^const CANCEL_CHAT: bool8 = false;$$/const CANCEL_CHAT: bool8 = true;/' "$$workers/control.omg"
	        grep -Fxq 'const CANCEL_CHAT: bool8 = true;' "$$workers/control.omg"
	    fi
	elif test "$(DIRECT_CHAT)" = 1 || test "$(DIRECT_HTTP)" = 1; then
	    guests="$$stage/examples/streams/guests"
	    mkdir "$$guests"
	    cp "$$NETWORK/examples/streams/guests/"*.omg "$$guests/"
	    if test "$(DIRECT_HTTP)" = 1; then
	        sed -i 's|^use guests/chat.omg as service;$$|use guests/http.omg as service;|' "$$guests/provider.omg"
	        grep -Fxq 'use guests/http.omg as service;' "$$guests/provider.omg"
	    fi
	    build="$$stage/examples/streams/build.omg"
	    sed -i 's|^use main.omg;$$|use guests/main.omg as main;|; /use {cathedral_fetch}\/tasks.omg;/d; /Build::select_provider::<|tasks|::Applications/d' "$$build"
	    grep -Fxq 'use guests/main.omg as main;' "$$build"
	elif test "$(CHAT)" = 1; then
	    for dependency in integrations/cathedral/chat examples/streams/chat; do
	        mkdir -p "$$stage/$$dependency"
	        cp "$$NETWORK/$$dependency/"*.omg "$$stage/$$dependency/"
	    done
	    cp "$$NETWORK/examples/streams/chat/process/session.omg" "$$stage/examples/streams/chat/"
	    sed -i 's|\.\./\.\./\.\./Cathedral/source/|../../../../../../|g' "$$stage/integrations/cathedral/chat/build.omg"
	    entry="$$stage/examples/streams/main.omg"
	    sed -i 's|^use provider.omg;$$|use chat/provider.omg as provider;|;s|^use consumer.omg;$$|use chat/consumer.omg as consumer;|' "$$entry"
	    grep -Fxq 'use chat/provider.omg as provider;' "$$entry"
	    grep -Fxq 'use chat/consumer.omg as consumer;' "$$entry"
	    build="$$stage/examples/streams/build.omg"
	    for dependency in ../../integrations/cathedral/chat ../../../../../applications/chat/app; do
	        sed -i "/location: \"..\\/..\\/protocols\\/dns\"/a\\    _ = |dependency|::add(builder, |dependency|::from_source(Source::Path { location: \"$$dependency\" }));" "$$build"
	        grep -Fq "location: \"$$dependency\"" "$$build"
	    done
	elif test "$(DATAGRAM)" = 1; then
	    entry="$$stage/examples/streams/main.omg"
	    sed -i 's/^use provider.omg;$$/use datagram_provider.omg as provider;/;s/^use consumer.omg;$$/use datagram_client.omg as consumer;/' "$$entry"
	    grep -Fxq 'use datagram_provider.omg as provider;' "$$entry"
	    grep -Fxq 'use datagram_client.omg as consumer;' "$$entry"
	elif test "$(ACCEPT)" = 1; then
	    entry="$$stage/examples/streams/main.omg"
	    sed -i 's/^use provider.omg;$$/use server.omg as provider;/;s/^use consumer.omg;$$/use worker.omg as consumer;/' "$$entry"
	    grep -Fxq 'use server.omg as provider;' "$$entry"
	    grep -Fxq 'use worker.omg as consumer;' "$$entry"
	fi
	if test "$(GUEST)" = events; then
	    for dependency in clients/eventsource protocols/sse examples/events examples/events/subscription; do
	        mkdir -p "$$stage/$$dependency"
	        cp "$$NETWORK/$$dependency/"*.omg "$$stage/$$dependency/"
	    done
	    sed -i 's|\.\./\.\./\.\./Cathedral/source/|../../../../../../|g' "$$stage/examples/events/build.omg"
	fi
	if test -n "$(filter chromatic gallery,$(GUEST))"; then
	    for dependency in clients/cache clients/cookies protocols/url; do
	        mkdir -p "$$stage/$$dependency"
	        cp "$$NETWORK/$$dependency/"*.omg "$$stage/$$dependency/"
	    done
	    mkdir -p "$$stage/Chromatic" "$$stage/examples/chromatic/navigation"
	    git -C "$$NETWORK/../Chromatic" archive "$(CHROMATIC_REV)" -- source | tar -xC "$$stage/Chromatic"
	    cp "$$NETWORK/examples/chromatic/"*.omg "$$stage/examples/chromatic/"
	    cp "$$NETWORK/examples/chromatic/navigation/"*.omg "$$stage/examples/chromatic/navigation/"
	    sed -i -e 's|\.\./\.\./\.\./Cathedral/source/|../../../../../../|g' \
	        -e 's|\.\./\.\./\.\./Chromatic/source|../../Chromatic/source|g' "$$stage/examples/chromatic"/{build,navigation/build}.omg
	fi
	if test "$(GUEST)" = gallery; then
	    mkdir -p "$$stage/examples/gallery/reload"
	    cp "$$NETWORK/examples/gallery/reload/"*.omg "$$stage/examples/gallery/reload/"
	    if test "$(RESET_ON_CLOSE)" = 1; then
	        entry="$$stage/examples/gallery/main.omg"
	        grep -Fq '|provider|::run(' "$$entry"
	        sed -i 's/|provider|::run(/|provider|::run_with_reset(/' "$$entry"
	        grep -Fq '|provider|::run_with_reset(' "$$entry"
	    elif test "$(RELOAD)" = 1 || test "$(REDIRECTS)" = 1; then
	        worker=refresh
	        if test "$(REDIRECTS)" = 1; then worker=journey; fi
	        entry="$$stage/examples/gallery/main.omg"
	        grep -Fxq 'use consumer.omg;' "$$entry"
	        sed -i "s/^use consumer.omg;$$/use $$worker.omg as consumer;/" "$$entry"
	        grep -Fxq "use $$worker.omg as consumer;" "$$entry"
	    fi
	fi
	cp "$$NETWORK/examples/cathedral/link.json" "$$stage/examples/$(GUEST)/"

replay:
	@inspect=build/inspect/inspect
	for capture in allowed altered refused; do
	    file="$(SAMPLE)/$$capture.pcap"
	    timeout 10 "$$inspect" "$$file" --tsv arp.target_ip --where 'arp.operation=1 && arp.sender_ip=0.0.0.0' </dev/null >build/guest-probe.tsv
	    printf 'packet\tarp.target_ip\n5\t167772687\n6\t167772687\n7\t167772687\n' | cmp - build/guest-probe.tsv
	    timeout 10 "$$inspect" "$$file" --tsv dns.answer.a --where 'udp.checksum_status=2 && dns.qname=omega.invalid && dns.answer.a' </dev/null >build/guest-"$$capture".tsv
	done
	printf 'packet\tdns.answer.a\n11\t167772674\n' | cmp - build/guest-allowed.tsv
	cmp build/guest-allowed.tsv build/guest-altered.tsv
	printf 'packet\tdns.answer.a\n11\t167772681\n' | cmp - build/guest-refused.tsv
	for capture in allowed altered; do
	    file="$(SAMPLE)/$$capture.pcap"
	    timeout 10 "$$inspect" "$$file" --follow 14 --full --http </dev/null >build/guest-"$$capture".jsonl
	    cmp $(SAMPLE)/follow.jsonl build/guest-"$$capture".jsonl
	    timeout 10 "$$inspect" "$$file" --follow 14 --object 1 </dev/null >build/guest-"$$capture".body
	done
	printf 'NET-HTTP%.0s' {1..1024} | cmp - build/guest-allowed.body
	{ printf 'NET-HTTP%.0s' {1..1023}; printf 'NET-HTTX'; } | cmp - build/guest-altered.body
	timeout 10 "$$inspect" $(SAMPLE)/refused.pcap --where tcp </dev/null >build/guest-denied.jsonl
	test ! -s build/guest-denied.jsonl
	$(MAKE) --no-print-directory -f examples/concurrent/peer.mk replay
	$(MAKE) --no-print-directory -f examples/sharing/peer.mk replay
	$(MAKE) --no-print-directory -f examples/listening/peer.mk replay
	$(MAKE) --no-print-directory -f examples/streams/peer.mk replay
	$(MAKE) --no-print-directory -f examples/streams/incoming/peer.mk replay
	$(MAKE) --no-print-directory -f examples/streams/datagrams/peer.mk replay
	$(MAKE) --no-print-directory -f examples/streams/chat/peer.mk replay
	$(MAKE) --no-print-directory -f examples/streams/workers/peer.mk replay
	$(MAKE) --no-print-directory -f examples/streams/guests/peer.mk replay
	$(MAKE) --no-print-directory -f examples/streams/guests/http.mk replay
	$(MAKE) --no-print-directory -f examples/streams/sntp/peer.mk replay replay-token
	$(MAKE) --no-print-directory -f examples/streams/mqtt/peer.mk replay replay-mdns
	$(MAKE) --no-print-directory -f examples/resources/peer.mk replay
	$(MAKE) --no-print-directory -f examples/resources/peer.mk replay-dns
	$(MAKE) --no-print-directory -f examples/resources/peer.mk replay-renewal
	$(MAKE) --no-print-directory -f examples/resources/dns/service.mk replay replay-probes replay-gateway
	$(MAKE) --no-print-directory -f examples/resources/upload/peer.mk replay
	$(MAKE) --no-print-directory -f examples/resources/download/peer.mk replay
	$(MAKE) --no-print-directory -f examples/gallery/peer.mk replay
	$(MAKE) --no-print-directory -f examples/gallery/reload/peer.mk replay
	$(MAKE) --no-print-directory -f examples/gallery/redirects/peer.mk replay

include examples/cathedral/guest.mk
include examples/cathedral/reader.mk
