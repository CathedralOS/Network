SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
.DEFAULT_GOAL := replay
.PHONY: prepare verify capture replay
NETWORK ?= $(CURDIR)
export NETWORK
include $(NETWORK)/examples/gallery/redirects/capture.mk

prepare:
	@case "$$MODE" in
	    follow|foreign|credentials|ambiguous|loop|limit|class) ;;
	    *) exit 1;;
	esac
	make --no-print-directory -f "$$NETWORK/examples/gallery/peer.mk" prepare MODE=gallery
	for root in guide cards; do
	    if test "$$root" = cards; then badge=1; else badge=2; fi
	    {
	        printf '<!doctype html>\n'
	        printf '<link rel="stylesheet" href="../cards/theme.css">\n'
	        printf '<img src="../cards/%s.svg">\n' "$$badge"
	        printf '<img src="/cards/poster.svg#main">\n'
	    } >"site/$$root/index.html"
	done
	next=../two
	final='HTTP://OMEGA.INVALID:18184/cards/index.html#page'
	badge='./3.svg#portrait'
	extra=
	case "$$MODE" in
	    foreign) next='//other.invalid:18184/cards/index.html';;
	    credentials) next='http://user@omega.invalid:18184/cards/index.html';;
	    ambiguous) extra='add_header Location /cards/index.html always;';;
	    loop) next='.././start#again';;
	    limit) final=three;;
	    class) badge=theme.css;;
	esac
	{
	    echo "location = /cards/path/next { $$extra return 307 \"$$next\"; }"
	    echo "location = /cards/two { return 308 \"$$final\"; }"
	    echo "location = /cards/1.svg { return 302 \"$$badge\"; }"
	} >cases.conf

verify:
	@mode="$$MODE"
	capture="$$PWD/$$mode.pcap"
	make -C "$$mode" --no-print-directory -f "$$NETWORK/examples/gallery/redirects/peer.mk" capture CAPTURE="$$capture"
	cd "$$mode"
	export LC_ALL=C
	sed 's/\\x22/"/g' access.log | sort -t'|' -k1,1n -k2,2n | cmp - expected.log
	timeout 20 tshark -r "$$capture" -d tcp.port==18184,http -o tcp.check_checksum:TRUE -Y http.response -Tfields \
	    -e tcp.dstport -e http.request.uri -e http.response.code </dev/null | sort -s -k1,1n >replies.tsv
	awk -F'|' '{split($$3,request," ");print $$1 "\t" request[2] "\t" $$5}' expected.log | cmp - replies.tsv
	log="../$$mode.log"
	grep -aFxq "Gallery accounts $$(paste -sd' ' accounts)" "$$log"
	awk '/^Gallery redirects / {if (NF!=7 || $$7<=0) bad=1; print $$3,$$4,$$5,$$6}
	    END {exit bad}' "$$log" | sort -rn | cmp - counters
	status=$$(awk 'NR==1 {print $$4}' counters)
	if test "$$mode" = follow; then
	    grep -aq 'Network HTTP service released two orderly connections' "$$log"
	else
	    grep -aq 'Network HTTP service released one orderly connection and one cancelled session' "$$log"
	fi
	grep -aFq "Cathedral kernel: initial program stopped: Returned($$status)" "$$log"
	echo "PASS: $$mode IPv$$IP_VERSION $$(wc -l <expected.log) requests, status $$status"

replay:
	@for family in 4 6; do
	    out="build/redirects-$$family"
	    for mode in follow foreign credentials ambiguous loop limit class; do
	        mkdir -p "$$out/$$mode"
	        gzip -cd "$$NETWORK/examples/gallery/redirects/$$mode-$$family.pcap.gz" >"$$out/$$mode.pcap"
	        make -C "$$out/$$mode" --no-print-directory -f "$$NETWORK/examples/gallery/redirects/peer.mk" prepare capture \
	            MODE="$$mode" IP_VERSION="$$family" CAPTURE="$$PWD/$$out/$$mode.pcap"
	    done
	done
