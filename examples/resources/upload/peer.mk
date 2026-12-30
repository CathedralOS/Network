SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
.DEFAULT_GOAL := replay
.PHONY: prepare verify replay inspect-capture
include $(NETWORK)/examples/resources/upload/capture.mk
NETWORK ?= $(CURDIR)

prepare:
	@mkdir site
	printf 'resource%.0s' {1..1024} >site/asset
	mkdir site/drop
	if test "$$MODE" = early; then
	    echo 'client_max_body_size 4096;' >limits.conf
	else
	    echo 'client_max_body_size 8192;' >limits.conf
	fi
	if test "$$MODE" = conflict-put; then mkdir site/drop/records.bin; fi

verify inspect-capture:
	@mode="$$MODE"
	family="$$IP_VERSION"
	tool="$$NETWORK/build/inspect/inspect"
	capture="$$mode.pcap"
	out="$$mode/observed"
	$(check_upload)
	if test "$@" = inspect-capture; then exit 0; fi
	grep -aq 'Network reader has no device' "$$mode.log"
	grep -aq 'Network supervisor has no device' "$$mode.log"
	grep -aq 'Network concurrent HTTP asset verified' "$$mode.log"
	test "$$(grep -ac 'Network cross-origin PUT denied before write' "$$mode.log")" = 1
	awk -v mode="$$mode" -v sent="$$sent" '
	    /^Network PUT body / {
	        if (mode=="early") {
	            if (NF!=8 || $$4<=$$5 || $$4>4097 || $$6!=512*$$5 || $$7+150!=sent || $$8!=$$5) bad=1
	        } else if (NF!=8 || $$4<$$5 || $$4>4097 || $$5<32 || $$6<=8192 || $$6>512*$$5 || $$7!=8192 || $$8!=$$5-1 || (mode=="retry" && $$4<=$$5)) bad=1
	        bodies++
	    }
	    /^Network PUT account / {
	        if (NF!=7) bad=1
	        if (mode=="early") {
	            if ($$4!=sent || $$5!=0 || $$6!=1 || $$7!=1) bad=1
	        } else if (mode=="conflict-put" ? $$4!=8342 || $$5<=0 || $$6!=1 || $$7!=1 : $$4!=8449 || $$5<=8192 || $$6!=0 || $$7!=2) bad=1
	        accounts++
	    }
	    /^Network resource waits / {if ($$8>0 && $$10>0) overlap++}
	    /^Network resource cost / {
	        if (NF!=10 || $$4>2 || seen[$$4]++ || $$5<=0 || $$6<=0 || $$7<=0) bad=1
	    }
	    END {exit bad || bodies!=1 || accounts!=1 || overlap!=1 || !seen[0] || !seen[1] || !seen[2]}
	' "$$mode.log"
	if test "$$mode" = early; then
	    grep -aq 'Network PUT stopped before body completion' "$$mode.log"
	    grep -aq 'Network HTTP service released one orderly connection and one cancelled session' "$$mode.log"
	    grep -aq 'Cathedral kernel: initial program stopped: Returned(57)' "$$mode.log"
	    grep -Fq 'client intended to send too large body: 8192 bytes' "$$mode-http.log"
	    test ! -e "$$mode/site/drop/records.bin"
	elif test "$$mode" = conflict-put; then
	    grep -aq 'Network PUT conflict retired without replay' "$$mode.log"
	    grep -aq 'Network HTTP service released one orderly connection and one cancelled session' "$$mode.log"
	    grep -aq 'Cathedral kernel: initial program stopped: Returned(52)' "$$mode.log"
	    test -d "$$mode/site/drop/records.bin"
	    test -z "$$(ls -A "$$mode/site/drop/records.bin")"
	else
	    grep -aq 'Network PUT and readback verified 8192 bytes' "$$mode.log"
	    grep -aq 'Network HTTP service released two orderly connections' "$$mode.log"
	    grep -aq 'Cathedral kernel: initial program stopped: Returned(0)' "$$mode.log"
	    records | cmp - "$$mode/site/drop/records.bin"
	fi
	awk -F'|' -v mode="$$mode" '
	    NF!=8 || $$4!="omega.invalid:18184" || $$7!="identity" {bad=1}
	    $$1==41910 && $$2==1 && $$3=="GET /asset HTTP/1.1" && $$5==200 && $$6==8192 && $$8=="close" {asset++; next}
	    $$1==41911 && $$2==1 && $$3=="PUT /drop/records.bin HTTP/1.1" && $$8=="-" {
	        if (mode=="early" ? $$5!=413 : mode=="conflict-put" ? $$5!=409 || $$6<=0 : $$5!=201 || $$6!=0) bad=1
	        put++; next
	    }
	    $$1==41911 && $$2==2 && $$3=="GET /drop/records.bin HTTP/1.1" && $$5==200 && $$6==8192 && $$8=="close" {readback++; next}
	    {bad=1}
	    END {exit bad || asset!=1 || (mode=="early" ? put>1 || readback : put!=1 || readback!=(mode=="conflict-put" ? 0 : 1))}
	' "$$mode/access.log"
	timeout 15 tshark -nr "$$capture" -d tcp.port==18184,http -Y 'http.request or http.response' -Tfields \
	    -e tcp.srcport -e http.request.method -e http.request.uri -e http.host \
	    -e http.content_length -e http.response.code -e http.file_data </dev/null >"$$out.tshark"
	awk -F '\t' -v expected="$$(records | hex)" -v mode="$$mode" '
	    $$1==41911 && $$2=="PUT" && $$3=="/drop/records.bin" && $$4=="omega.invalid:18184" && $$5==8192 && $$7==expected {put++; next}
	    $$1==18184 && $$6==201 && $$5==0 {created++; next}
	    $$1==18184 && $$6==413 && $$5>0 {early++; next}
	    $$1==18184 && $$6==409 && $$5>0 {conflict++; next}
	    $$1==18184 && $$6==200 && $$7==expected {readback++; next}
	    END {
	        if (mode=="early") exit early!=1 || put || created || conflict || readback || NR!=3
	        if (put!=1 || NR!=(mode=="conflict-put" ? 4 : 6)) exit 1
	        exit (mode=="conflict-put" ? conflict!=1 || created || readback : conflict || created!=1 || readback!=1)
	    }
	' "$$out.tshark"
	timeout 15 tshark -nr "$$capture" -Y 'tcp.srcport==41911 && tcp.analysis.retransmission' \
	    -Tfields -e frame.number -e tcp.seq_raw -e tcp.len </dev/null >"$$out.repeated"
	if test "$$mode" = retry; then
	    printf '%s\t%s\t256\n' "$$repeated" "$$sequence" | cmp - "$$out.repeated"
	    awk '$$3=="DROP" {drops+=$$1} END {exit drops!=1}' "$$mode/drops.log"
	else test ! -s "$$out.repeated"; fi
	echo "PASS: $$mode IPv$$family Linux peer and broker evidence"

replay:
	@tool="$$NETWORK/build/inspect/inspect"
	for family in 4 6; do
	    for mode in upload retry conflict-put early; do
	        out="build/put-$$mode-$$family"
	        capture="$$out.pcap"
	        gzip -cd "examples/resources/upload/$$mode-$$family.pcap.gz" >"$$capture"
	        $(check_upload)
	    done
	done
