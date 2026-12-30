SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
.DEFAULT_GOAL := replay
.PHONY: prepare capture verify replay
NETWORK ?= $(CURDIR)
export NETWORK
include $(NETWORK)/examples/gallery/fixtures.mk
include $(NETWORK)/examples/gallery/capture.mk

# Cross-check request order, connection reuse, bytes and terminal
# dispositions against independent nginx, TShark and guest evidence.
verify:
	@mode="$$MODE"
	capture="$$PWD/$$mode.pcap"
	make -C "$$mode" --no-print-directory -f "$$NETWORK/examples/gallery/peer.mk" capture CAPTURE="$$capture"
	cd "$$mode"
	export LC_ALL=C
	sort -t'|' -k1,1n -k2,2n access.log | cmp - expected.log
	timeout 20 tshark -r "$$capture" -d tcp.port==18184,http -o tcp.check_checksum:TRUE -Y http.request -Tfields \
	    -e tcp.srcport -e http.request.uri -e http.host </dev/null | sort -s -k1,1n >tshark.tsv
	awk -F'|' '{split($$3,request," ");print $$1 "\t" request[2] "\t" $$4}' expected.log | cmp - tshark.tsv
	log="../$$mode.log"
	grep -aq 'Network reader has no device' "$$log"
	grep -aq 'Network supervisor has no device' "$$log"
	grep -aFxq "Gallery accounts $$(paste -sd' ' accounts)" "$$log"
	read -r media guide <counts
	grep -aFxq "Gallery discovered 0 $$guide" "$$log"
	grep -aFxq "Gallery verified 0 $$guide" "$$log"
	if test "$$mode" != blocked && test "$$mode" != duplicate; then
	    grep -aFxq "Gallery discovered 2 $$media" "$$log"
	    grep -aq 'Gallery withholding image reads' "$$log"
	fi
	case "$$mode" in
	    duplicate) status=29; grep -aq 'Gallery rejected unsupported response before delivery' "$$log";;
	    blocked) status=27; grep -aq 'Gallery refused document before linked requests' "$$log";;
	    preview) status=28; grep -aq 'Gallery cancelled unread preview' "$$log";;
	    *) status=0; grep -aFxq "Gallery verified 2 $$media" "$$log";;
	esac
	grep -aFq "Cathedral kernel: initial program stopped: Returned($$status)" "$$log"
	echo "PASS: $$mode IPv$$IP_VERSION $$(wc -l <expected.log) requests on exactly two connections"

replay:
	@for trial in gallery-4 preview-6; do
	    mode=$${trial%-*}
	    family=$${trial#*-}
	    out="build/$$trial"
	    mkdir -p "$$out"
	    make -C "$$out" --no-print-directory -f "$$NETWORK/examples/gallery/peer.mk" prepare capture MODE="$$mode" IP_VERSION="$$family" \
	        CAPTURE="$$NETWORK/examples/gallery/$$trial.pcap"
	done
