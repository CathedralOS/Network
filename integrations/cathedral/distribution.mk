# Export a bounded set of Network sources under Cathedral's source root.
# The default check works on a disposable tree. Never update an existing export.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
.DEFAULT_GOAL := check
.PHONY: export check
CATHEDRAL ?= ../Cathedral
OMEGA ?= omega
CHAT ?= 0
ifeq ($(CHAT),1)
APPLICATION := network-chat
CLIENT := chat
PROGRAM := examples/streams/chat/process
LIBRARY := libnetwork_chat_leaf.so
CHECK := libraries/network/integrations/cathedral/chat
CHAT_MODEL := source/distribution/applications/chat/app
else ifeq ($(CHAT),0)
APPLICATION := network-reader
CLIENT := http
PROGRAM := examples/resources/reader
LIBRARY := libnetwork_reader.so
CHECK := applications/network-reader/process/asset
else
$(error Use CHAT=0 or CHAT=1)
endif
export OUTPUT
export NETWORK_REV ?= HEAD

export:
	@export LC_ALL=C
	test -n "$${OUTPUT:-}" || { echo 'Set OUTPUT to a new directory' >&2; exit 1; }
	test ! -e "$$OUTPUT" && test ! -L "$$OUTPUT" || { echo 'Destination already exists' >&2; exit 1; }
	root=$$(git rev-parse --show-toplevel)
	test "$$(pwd -P)" = "$$root"
	revision=$$(git rev-parse --verify --end-of-options "$${NETWORK_REV}^{commit}")
	tmp=$$(mktemp -d -- "$$(dirname -- "$$OUTPUT")/.network.XXXXXXXX")
	trap 'rm -rf -- "$$tmp"' EXIT
	tree="$$tmp/export"
	raw="$$tmp/raw"
	library="$$tree/source/distribution/libraries/network"
	application="$$tree/source/distribution/applications/$(APPLICATION)/process"
	mkdir -p "$$raw" "$$library" "$$application"
	packages=(core/internet protocols/{ethernet,arp,ipv4,ipv6,ndp,icmp,tcp,udp}
	    stack/{sockets,transport,pmtu,neighbor,routing,endpoints/tcp_window}
	    integrations/cathedral/streams)
	if test "$(CHAT)" = 1; then packages+=(integrations/cathedral/chat)
	else packages+=(protocols/{url,http} clients/http integrations/cathedral/http)
	fi
	reader=$(PROGRAM)
	git archive "$$revision" -- "$${packages[@]}" "$$reader" | tar -xC "$$raw"
	symlink=$$(find "$$raw" -type l -print -quit)
	test -z "$$symlink"
	for package in "$${packages[@]}"; do
	    mkdir -p "$$library/$$package"
	    cp "$$raw/$$package/"*.omg "$$library/$$package/"
	done
	cp "$$raw/$$reader/"*.omg "$$raw/$$reader/link.json" "$$application/"
	# Replace only literal manifest paths to the sibling Cathedral or
	# to the Network library. Keep all implementation and test files intact.
	sed -i 's|\.\./Cathedral/source/|../../../|g' "$$library"/integrations/cathedral/{$(CLIENT),streams}/build.omg
	if test "$(CHAT)" = 1; then
	    sed -i -e 's|\.\./Cathedral/source/||g' \
	        -e 's|"../../../../integrations/|"../../../libraries/network/integrations/|g' \
	        -e 's|"../../../../stack/|"../../../libraries/network/stack/|g' "$$application/build.omg"
	else
	    mkdir "$$application/asset"
	    cp "$$raw/$$reader/asset/"*.omg "$$application/asset/"
	    sed -i -e 's|Cathedral/source/||g' -e 's|/integrations/cathedral/http"|/libraries/network/integrations/cathedral/http"|g' \
	        -e 's|/clients/http"|/libraries/network/clients/http"|g' "$$application"/{,asset/}build.omg
	fi
	# Validate all dependency paths before publishing to the new directory.
	(
	    cd "$$tree"
	    while read -r manifest; do
	        # The component packager records local paths only.
	        if grep -Eq 'Source::Git' "$$manifest"; then exit 1; fi
	        while read -r location; do
	            target=$$(realpath -m "$$(dirname "$$manifest")/$$location")
	            case "$$target" in
	                "$$PWD"/source/platform/*) continue;;
	                "$$PWD"/source/distribution/applications/chat/app) test "$(CHAT)" = 1;;
	                "$$PWD"/source/distribution/*) test -f "$$target/build.omg";;
	                *) echo "Unexpected package $$location in $$manifest" >&2; exit 1;;
	            esac
	        done < <(sed -n 's/.*location: "\([^"]*\)".*/\1/p' "$$manifest")
	    done < <(find source -name build.omg)
	    printf '%s\n' "$$revision" >network.commit
	    find source -type f -print0 | sort -z | xargs -0 sha256sum >network.sha256
	    sha256sum --quiet -c network.sha256
	)
	mv -Tn -- "$$tree" "$$OUTPUT"
	test ! -d "$$tree"
	echo "Exported Network $$revision to $$OUTPUT"

check:
	@tmp=$$(mktemp -d)
	trap 'rm -rf -- "$$tmp"' EXIT
	$(MAKE) --no-print-directory -f integrations/cathedral/distribution.mk export OUTPUT="$$tmp/guest"
	if $(MAKE) --no-print-directory -f integrations/cathedral/distribution.mk export OUTPUT="$$tmp/guest" 2>"$$tmp/repeat.log"; then exit 1; fi
	grep -Fxq 'Destination already exists' "$$tmp/repeat.log"
	ln -s "$$tmp/missing" "$$tmp/refused"
	if $(MAKE) --no-print-directory -f integrations/cathedral/distribution.mk export OUTPUT="$$tmp/refused" 2>"$$tmp/symlink.log"; then exit 1; fi
	grep -Fxq 'Destination already exists' "$$tmp/symlink.log"
	test -L "$$tmp/refused" && test ! -e "$$tmp/missing" || exit 1
	git -C "$(CATHEDRAL)" archive HEAD -- source/platform/{contracts/{network,reference},libraries/user-runtime,services/network} $(CHAT_MODEL) | tar -xC "$$tmp/guest"
	(cd "$$tmp/guest" && sha256sum --quiet -c network.sha256)
	reader="$$tmp/guest/source/distribution/applications/$(APPLICATION)/process"
	timeout 180 "$(OMEGA)" build --compare-tests --build-dir "$$tmp/tests" "$$tmp/guest/source/distribution/$(CHECK)/build.omg" </dev/null
	if test "$(CHAT)" = 0; then
	    timeout 180 "$(OMEGA)" build --compare-tests --build-dir "$$tmp/http-tests" "$$tmp/guest/source/distribution/libraries/network/integrations/cathedral/http/build.omg" </dev/null
	fi
	timeout 240 "$(OMEGA)" build --target linux_x86_64 --build-dir "$$tmp/entry" "$$reader/build.omg" </dev/null
	readelf --wide --dyn-syms "$$tmp/entry/$(LIBRARY)" | awk '$$4=="FUNC" && $$5=="GLOBAL" && $$7!="UND" && $$8=="omega_app_step" {entries++} END {exit entries!=1}'
