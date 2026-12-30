# Build a separate user application in an independent Cathedral source tree.
# The same tools and kernel revision package the laboratory's provider.
SEPARATE_READER ?= 0
ifneq ($(SEPARATE_READER),0)
ifneq ($(GUEST):$(SEPARATE_READER):$(SERVICE):$(DNS_TCP):$(DNS_TTL):$(UPLOAD):$(DOWNLOAD),resources:1:0:0:0:0:0)
$(error Use SEPARATE_READER=1 with GUEST=resources and no other resource profile)
endif
endif

# The caller supplies 1 for Chat and 0 for the HTTP reader. The two
# closures are built in different stock trees even in the same boot.
define prepare_reader
	reader_chat=$(1)
	[[ "$$LAB" = /* ]]
	reader_work=$$(mktemp -d "$$LAB/reader.XXXXXXXX")
	reader_root="$$reader_work/stock"
	application=network-reader
	if test "$$reader_chat" = 1; then application=network-chat; fi
	reader="distribution/applications/$$application/process"
	echo "Reader work directory: $$reader_work"
	$(MAKE) -C "$$NETWORK" --no-print-directory -f integrations/cathedral/distribution.mk export CHAT="$$reader_chat" OUTPUT="$$reader_work/export" NETWORK_REV=HEAD
	mkdir "$$reader_root"
	git -C "$$LAB/Cathedral" archive HEAD | tar -xC "$$reader_root"
	for package in libraries/network "applications/$$application"; do
	    destination="$$reader_root/source/distribution/$$package"
	    test "$$(realpath -m "$$destination")" = "$$destination"
	    test ! -e "$$destination" && test ! -L "$$destination" || exit 1
	    cp -a "$$reader_work/export/source/distribution/$$package" "$$destination"
	done
endef

define build_reader
	reader_out="$$reader_root/build/omega-root-user/$$reader"
	reader_image="$$reader_out/program.elf"
	(
	    cd "$$reader_root"
	    sha256sum --quiet -c "$$reader_work/export/network.sha256"
	    for cmd in source-layout check-boundary; do
	        timeout 300 "$$harness" "--$$cmd" "$$PWD" "$$OMEGA_BIN" linux_x86_64 "$$OMEGA_LIBRARY_ROOT" </dev/null
	    done
	    checks="source/$$reader/asset"
	    cp "$$reader_work/export/network.sha256" "$$reader_work/distribution.sha256"
	    if test "$$reader_chat" = 1; then
	        checks=source/distribution/libraries/network/integrations/cathedral/chat
	        sha256sum source/distribution/applications/chat/app/*.omg >>"$$reader_work/distribution.sha256"
	        LC_ALL=C sort -o "$$reader_work/distribution.sha256" -k2 "$$reader_work/distribution.sha256"
	        timeout 180 "$$OMEGA_BIN" build --compare-tests --build-dir build/model-tests source/distribution/applications/chat/app/build.omg </dev/null
	    else
	        timeout 180 "$$OMEGA_BIN" build --compare-tests --build-dir build/http-tests source/distribution/libraries/network/integrations/cathedral/http/build.omg </dev/null
	    fi
	    timeout 180 "$$OMEGA_BIN" build --compare-tests --build-dir build/reader-tests "$$checks/build.omg" </dev/null
	    timeout 30 "$$packager" deps "$$PWD/source" "$$PWD/source/$$reader" </dev/null >"$$reader_work/inputs.tsv"
	    # Check every exported file is in the component receipt's input list.
	    # Refuse physical drivers and any accidental inclusion of the lab.
	    awk -F '\t' -v prefix="$$PWD/" '
	        $$1=="FILE" && index($$2,prefix "source/distribution/")==1 {
	            print $$3 "  " substr($$2,length(prefix)+1)
	        }
	        $$1=="ROOT" && (index($$2,prefix "source/platform/drivers/")==1 || index($$2,prefix "source/distribution/lab/")==1) { exit 1 }
	    ' "$$reader_work/inputs.tsv" | LC_ALL=C sort -k2 | cmp - "$$reader_work/distribution.sha256"
	    timeout 300 "$$builder" build-user-root-options "$$PWD" "$$OMEGA_BIN" linux_x86_64 \
	        "$$PWD/source/$$reader" "$$LLVM_BIN/clang" "$$LLVM_BIN/ld.lld" \
	        "$$packager" "$$extractor" "$$manifest" "$$linker" "$$OMEGA_LIBRARY_ROOT" </dev/null
	    test -s "$$reader_image"
	    digest=$$(sha256sum "$$reader_image" | cut -d' ' -f1)
	    grep -Fq "\"elf_sha256\": \"$$digest\"" "$$reader_out/receipt.json"
	    objdump -d "$$reader_image" >"$$reader_work/reader.asm"
	    if grep -E '[[:space:]]v[a-z0-9]+[[:space:]]' "$$reader_work/reader.asm"; then exit 1; fi
	    {
	        echo "Network $$(cat "$$reader_work/export/network.commit")"
	        echo "Cathedral $$(git -C "$$LAB/Cathedral" rev-parse HEAD)"
	        echo "ELF bytes $$(stat -c %s "$$reader_image")"
	        sha256sum "$$reader_image" "$$reader_out/receipt.json" "$$reader_work/inputs.tsv" "$$reader_work/export/network.sha256" "$$OMEGA_BIN"
	    } >"$$reader_work/build.txt"
	    echo "Separate reader ELF: $$reader_image"
	)
endef

.PHONY: package-reader
package-reader:
	@export NETWORK="$(CURDIR)"
	$(call prepare_reader,$(CHAT))
	cd "$$reader_root"
	$(build_harness)
	$(build_host_tools)
	$(build_reader)

# Boot from exact local sources. Keep the historical compiler separate
# from the compiler and library used for ordinary Network builds.
export GUEST_OMEGA
export CATHEDRAL
.PHONY: verify-reader verify-chat verify-workers verify-pair verify-http-pair
verify-reader verify-chat verify-workers verify-pair verify-http-pair:
	@export LC_ALL=C
	test "$$(id -u)" != 0
	workers=(none)
	network_tools=()
	direct_http=0
	if test "$@" != verify-pair && test "$@" != verify-http-pair; then
	    test -c /dev/net/tun
	    network_tools=("$${DNSMASQ:-dnsmasq}")
	fi
	case "$@" in
	    verify-pair|verify-http-pair)
	        if test "$@" = verify-http-pair; then
	            profile=(GUEST=streams DIRECT_HTTP=1)
	            direct_http=1
	        else
	            profile=(GUEST=streams DATAGRAM=1 CHAT=1 DIRECT_CHAT=1)
	        fi
	        cathedral_rev=6fc011b44ab36de69e11712d486684b43dc1a948
	        peers=(od)
	        ;;
	    verify-workers)
	        profile=(GUEST=streams DATAGRAM=1)
	        cathedral_rev=6fc011b44ab36de69e11712d486684b43dc1a948
	        workers=(both cancel)
	        peers=("$${NGINX_BIN:-nginx}")
	        ;;
	    verify-chat)
	        profile=(GUEST=streams DATAGRAM=1 CHAT=1)
	        cathedral_rev=6fc011b44ab36de69e11712d486684b43dc1a948
	        peers=()
	        ;;
	    verify-reader)
	        profile=(GUEST=resources SEPARATE_READER=1)
	        cathedral_rev=7298e36820cf19183926083de30a79b0edeaab95
	        peers=("$${NGINX_BIN:-nginx}")
	        ;;
	esac
	for tool in git ip unshare timeout objdump tshark "$${network_tools[@]}" "$${peers[@]}"; do
	    command -v "$$tool" >/dev/null
	done
	for path in "$$QEMU" "$$OVMF" "$$LLVM_BIN" "$$GUEST_OMEGA"; do
	    [[ "$$path" = /* && -e "$$path" ]]
	done
	for binary in "$$QEMU" "$$LLVM_BIN/clang" "$$LLVM_BIN/ld.lld"; do test -x "$$binary"; done
	test "$$(git -C "$$GUEST_OMEGA" rev-parse HEAD)" = e1b53fc4de40737f5fd1a0b9bbd7af8f96fcf3e2
	compiler_changes=$$(git -C "$$GUEST_OMEGA" status --porcelain --untracked-files=normal)
	test -z "$$compiler_changes"
	export OMEGA_BIN="$$GUEST_OMEGA/target/release/omega" OMEGA_LIBRARY_ROOT="$$GUEST_OMEGA/source/library"
	test -x "$$OMEGA_BIN" && test -d "$$OMEGA_LIBRARY_ROOT"
	export PATH="$$(dirname "$$OMEGA_BIN"):$$PATH"
	git -C "$$CATHEDRAL" cat-file -e "$$cathedral_rev^{commit}"
	network_changes=$$(git status --porcelain --untracked-files=normal)
	test -z "$$network_changes"
	network_rev=$$(git rev-parse HEAD)
	LAB=$$(mktemp -d "$${TMPDIR:-/tmp}/reader.XXXXXXXX")
	export LAB NETWORK="$$LAB/Network"
	echo "Reader boot lab: $$LAB"
	git clone --quiet --shared --no-checkout "$$(realpath "$$CATHEDRAL")" "$$LAB/Cathedral" </dev/null
	git clone --quiet --shared --no-checkout "$$PWD" "$$NETWORK" </dev/null
	git -C "$$NETWORK" switch --detach "$$network_rev"
	git -C "$$LAB/Cathedral" switch --detach "$$cathedral_rev"
	cd "$$LAB/Cathedral"
	$(build_harness)
	timeout 1800 unshare --user --map-root-user --net "$$harness" --boot "$$PWD" "$$OMEGA_BIN" linux_x86_64 smoke 120000 256 "$$QEMU" "$$OVMF" "$$OMEGA_LIBRARY_ROOT" "$$LLVM_BIN" </dev/null
	cd "$$NETWORK"
	timeout 360 "$$OMEGA_BIN" build --build-dir build/inspect tools/inspect/build.omg </dev/null
	for family in 4 6; do
	    if test "$@" = verify-pair || test "$@" = verify-http-pair; then
	        log="$$LAB/pair-$$family.log"
	        timeout 1800 $(MAKE) --no-print-directory -f examples/cathedral/Makefile package "$${profile[@]}" IP_VERSION="$$family" 2>&1 | tee "$$log"
	        guest=$$(sed -n 's/^Guest work directory: //p' "$$log")
	        [[ "$$guest" = "$$LAB"/guest.???????? ]]
	        dir="$$guest/build/network-guest"
	        kernel="$$dir/esp/EFI/BOOT/BOOTX64.EFI"
	        cp "$$LAB/Cathedral/build/boot-harness-rs/omega-kernel/out/cathedral.exe" "$$kernel"
	        sha256sum "$$kernel" "$$NETWORK/build/inspect/inspect" >>"$$dir/build.txt"
	        DIRECT_HTTP="$$direct_http" IP_VERSION="$$family" timeout 300 $(MAKE) -C "$$dir" --no-print-directory -f "$$NETWORK/examples/streams/guests/peer.mk" run 2>&1 | tee -a "$$log"
	        continue
	    fi
	    for scenario in "$${workers[@]}"; do
	        log="$$LAB/reader-$$family.log"
	        if test "$$scenario" != none; then log="$$LAB/workers-$$scenario-$$family.log"; fi
	        timeout 2400 $(MAKE) --no-print-directory -f examples/cathedral/Makefile tap "$${profile[@]}" WORKERS="$$scenario" IP_VERSION="$$family" 2>&1 | tee "$$log"
	    done
	done
