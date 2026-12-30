SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
.DEFAULT_GOAL := replay
.PHONY: prepare verify compare replay
NETWORK ?= $(CURDIR)
export NETWORK
include $(NETWORK)/examples/gallery/reload/capture.mk

prepare:
	@case "$$MODE" in
	    cold|revalidate|fresh|changed|mismatch) ;;
	    *) exit 1;;
	esac
	# Reuse the original stylesheet, two badges and large poster.
	MODE=gallery make --no-print-directory -f "$$NETWORK/examples/gallery/peer.mk" prepare
	: >"site/$$MODE"
	for port in 41910 41911; do
	    if test "$$port" = 41910; then root=cards; badge=1
	    else root=guide; badge=2
	    fi
	    {
	        printf '<!doctype html>\n'
	        printf '<link rel="stylesheet" href="../cards/theme.css">\n'
	        printf '<img src="../cards/%s.svg">\n' "$$badge"
	        printf '<img src="/cards/poster.svg#main">\n'
	    } >"site/$$root/index.html"
	    printf '/%s/index.html\n/cards/theme.css\n/cards/%s.svg\n/cards/poster.svg\n' "$$root" "$$badge" >"$$port.paths"
	done
	touch -d @1700000000 site/{guide,cards}/*

verify:
	@mode="$$MODE"
	capture="$$PWD/$$mode.pcap"
	make -C "$$mode" --no-print-directory -f "$$NETWORK/examples/gallery/reload/peer.mk" capture CAPTURE="$$capture"
	cd "$$mode"
	export LC_ALL=C
	sed 's/\\x22/"/g' access.log | sort -t'|' -k1,1n -k2,2n | cmp - expected.log
	timeout 20 tshark -r "$$capture" -d tcp.port==18184,http -o tcp.check_checksum:TRUE -Y http.response -Tfields \
	    -e tcp.dstport -e http.request.uri -e http.response.code </dev/null | sort -s -k1,1n >replies.tsv
	awk -F'|' '{split($$3,request," ");print $$1 "\t" request[2] "\t" $$5}' expected.log | cmp - replies.tsv
	log="../$$mode.log"
	grep -aFxq "Gallery accounts $$(paste -sd' ' accounts)" "$$log"
	awk '/^Gallery reload / {if (NF!=8 || $$8<=0) bad=1; print $$3,$$4,$$5,$$6,$$7}
	    END {exit bad}' "$$log" | sort -rn | cmp - counters
	status=0
	if test "$$mode" = mismatch; then
	    status=30
	    grep -aq 'Gallery refused unassociated 304' "$$log"
	    grep -aq 'Network HTTP service released one orderly connection and one cancelled session' "$$log"
	else grep -aq 'Network HTTP service released two orderly connections' "$$log"
	fi
	grep -aFq "Cathedral kernel: initial program stopped: Returned($$status)" "$$log"
	echo "PASS: $$mode IPv$$IP_VERSION $$(cat counts) $$(cat http.bytes)"

compare:
	@read -r requests bodies <cold/counts
	bytes=$$(cat cold/http.bytes)
	test "$$requests" = 16
	for mode in revalidate fresh changed; do
	    read -r sent received <"$$mode/counts"
	    total=$$(cat "$$mode/http.bytes")
	    if test "$$mode" = fresh; then test "$$sent" = 12
	    else test "$$sent" = 16
	    fi
	    test "$$total" -lt "$$bytes" && test "$$received" -lt "$$bodies" || exit 1
	    echo "PASS: $$mode saved $$((requests-sent)) GETs, $$((bodies-received)) body bytes and $$((bytes-total)) HTTP bytes"
	done

replay:
	@for family in 4 6; do
	    out="build/reload-$$family"
	    for mode in cold revalidate fresh changed mismatch; do
	        mkdir -p "$$out/$$mode"
	        gzip -cd "$$NETWORK/examples/gallery/reload/$$mode-$$family.pcap.gz" >"$$out/$$mode.pcap"
	        make -C "$$out/$$mode" --no-print-directory -f "$$NETWORK/examples/gallery/reload/peer.mk" prepare capture \
	            MODE="$$mode" IP_VERSION="$$family" CAPTURE="$$PWD/$$out/$$mode.pcap"
	    done
	    make -C "$$out" --no-print-directory -f "$$NETWORK/examples/gallery/reload/peer.mk" compare
	done
