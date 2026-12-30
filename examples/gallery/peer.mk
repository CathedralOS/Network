SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
.DEFAULT_GOAL := replay
.PHONY: prepare capture verify replay replay-reset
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
	# Require a complete guide exchange while the image reader
	# has no receive credit. Request references come from TShark reassembly.
	read -r zero opened writes reads <window
	reset=$$(cat reset.packet)
	if test "$$reset" -gt 0; then opened="$$reset"; fi
	if test "$$zero" -gt 0; then
	    timeout 20 tshark -r "$$capture" -d tcp.port==18184,http -o tcp.check_checksum:TRUE \
	        -Y 'tcp.dstport==41911 && http.response.code==200' -Tfields \
	        -e http.request_in -e frame.number -e http.request.uri </dev/null >guide.tsv
	    test "$$(wc -l <guide.tsv)" = "$$(wc -l <41911.paths)"
	    awk -v zero="$$zero" -v opened="$$opened" '
	        $$1>zero && $$2>$$1 && (!opened || $$2<opened) {print; count++}
	        END {exit !count}
	    ' guide.tsv >progress.tsv
	    echo "$$(wc -l <progress.tsv) guide responses paired while the image window was zero"
	fi
	log="../$$mode.log"
	if test "$${RESET_ON_CLOSE:-0}" = 1; then
	    expected=0
	    if test "$$reset" -gt 0; then expected=1; fi
	    grep -aFxq "Network HTTP resets $$expected" "$$log"
	    timeout 20 tshark -r "$$capture" -o tcp.check_checksum:TRUE -Y 'tcp.flags.reset==1 && tcp.checksum.status==1' -Tfields -e frame.number </dev/null >resets.tsv
	    if test "$$expected" = 1; then
	        printf '%s\n' "$$reset" | cmp - resets.tsv
	        test -s listener.txt && test -f after.txt && test ! -s after.txt || exit 1
	        if test "$$mode" = preview; then
	            awk '$$1=="ESTAB" && $$3>0 && $$0 ~ /timer:\(persist,/ {held++} END {exit held!=1}' stalled.txt
	        fi
	    else test ! -s resets.tsv
	    fi
	fi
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

replay: replay-reset
	@for trial in gallery-4 reordered-6 preview-6 blocked-4 duplicate-6; do
	    mode=$${trial%-*}
	    family=$${trial#*-}
	    out="build/$$trial"
	    mkdir -p "$$out"
	    make -C "$$out" --no-print-directory -f "$$NETWORK/examples/gallery/peer.mk" prepare capture MODE="$$mode" IP_VERSION="$$family" \
	        RESET_ON_CLOSE=0 CAPTURE="$$NETWORK/examples/gallery/$$trial.pcap"
	done

replay-reset:
	@for family in 4 6; do
	    for mode in preview blocked gallery; do
	        out="build/reset-$$mode-$$family"
	        mkdir -p "$$out"
	        gzip -cd "$$NETWORK/examples/gallery/reset/$$mode-$$family.pcap.gz" >"$$out/trace.pcap"
	        make -C "$$out" --no-print-directory -f "$$NETWORK/examples/gallery/peer.mk" prepare capture MODE="$$mode" \
	            RESET_ON_CLOSE=1 IP_VERSION="$$family" CAPTURE="$$PWD/$$out/trace.pcap"
	    done
	done
