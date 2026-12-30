# The two guests use one connection per request. Reassemble by SYN even
# when receive-window probes repeat a byte across the zero-window pause.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
guests := $(dir $(lastword $(MAKEFILE_LIST)))
include $(guests)capture.mk $(guests)../capture.mk

define exchanges
	profile=http
	$(compare)
	for station in alice bob; do
	    capture="$$prefix$$station.pcap"
	    out="$$result$$station"
	    inspect --tsv tcp.src_port,tcp.dst_port,tcp.flags,tcp.seq,tcp.ack,tcp.window,tcp.checksum_status,tcp.payload --where tcp >"$$out.tcp"
	    awk -F '\t' '
	        NR==1 {next}
	        {
	            reader=$$3==18184
	            port=reader ? $$2 : $$3
	            size=length($$9)/2
	            expected=port==41910 ? 64 : 8292
	            if ($$8!=2 || (port!=41910 && port!=41911)) bad=1
	        }
	        reader && $$4==2 {
	            if (syn[port] || size!=0 || (port==41911 && !closed[41910])) bad=1
	            syn[port]=$$1
	            request[port]=$$5+1
	            next
	        }
	        !reader && $$4==18 {
	            if (!syn[port] || response[port] || $$6!=request[port] || size!=0) bad=1
	            response[port]=$$5+1
	            next
	        }
	        {
	            if (!response[port] || closed[port] || ($$4!=16 && $$4!=17 && $$4!=24)) bad=1
	            sent=$$5-(reader ? request[port] : response[port])
	            received=$$6-(reader ? response[port] : request[port])
	            if (sent<0 || received<0) bad=1
	        }
	        reader && port==41911 && !$$7 {
	            if (received!=4096 || reopened) bad=1
	            zero=1
	        }
	        reader && port==41911 && $$7>0 && zero {reopened=1}
	        !reader && port==41911 && zero && size>0 {
	            if (!reopened && sent==4096 && size==1) probes++
	            if (reopened && sent+size==expected) resumed=1
	        }
	        !reader && $$4==17 {
	            if (sent!=expected || received!=96 || size!=0 || server_fin[port]) bad=1
	            server_fin[port]=1
	        }
	        reader && $$4==17 {
	            if (!server_fin[port] || sent!=96 || received!=expected+1 || size!=0 || reader_fin[port]) bad=1
	            reader_fin[port]=1
	        }
	        !reader && reader_fin[port] && $$4==16 && received==97 && sent==expected+1 && size==0 {closed[port]=1}
	        END {
	            if (bad || !closed[41910] || !closed[41911] || !probes || !resumed) exit 1
	            print syn[41910],syn[41911],probes
	        }
	    ' "$$out.tcp" >"$$out.events"
	    read -r denied asset probes <"$$out.events"
	    for path in other asset; do
	        start="$$denied"
	        if test "$$path" = asset; then start="$$asset"; fi
	        inspect --follow "$$start" --large --raw-a >"$$out.request"
	        printf 'GET /%s HTTP/1.1\r\nHost: omega.invalid:18184\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n' "$$path" | cmp - "$$out.request"
	        inspect --follow "$$start" --large --raw-b >"$$out.response"
	        if test "$$path" = other; then
	            printf 'HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n'
	        else
	            printf 'HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 8192\r\nConnection: close\r\n\r\n'
	            printf 'resource%.0s' {1..1024}
	        fi | cmp - "$$out.response"
	    done
	    echo "PASS: $$station IPv$$family, empty 403, $$probes one-byte probes, reopened window, 8192 asset bytes, two orderly closes"
	done
endef

.PHONY: verify replay
replay:
	@tool=build/inspect/inspect
	for family in 4 6; do
	    prefix="examples/streams/guests/http-$$family-"
	    result="build/guests-http-$$family-"
	    $(exchanges)
	done

verify:
	@tool="$$NETWORK/build/inspect/inspect"
	family="$$IP_VERSION"
	prefix=
	result=
	$(exchanges)
	mkdir streams
	for station in alice bob; do
	    summary="$$station.tcp"
	    capture="$$station.pcap"
	    $(verify_segments)
	    mv streams/tshark.tsv "$$station.tshark"
	    grep -aFq 'Direct supervisor has no device' "$$station.log"
	    grep -aFq 'Direct task and provider reclaimed' "$$station.log"
	    grep -aFq 'initial program stopped: Returned(0)' "$$station.log"
	done
	grep -aFq 'HTTP reader has no device' alice.log
	grep -aFq 'HTTP withholding reader credit for 400 ticks' alice.log
	grep -aFq 'HTTP read empty 403 and verified 8192 bytes after pause' alice.log
	grep -aFq 'Direct opens closes written read 2 2 192 8356' alice.log
	grep -aFq 'HTTP server has no device' bob.log
	grep -aFq 'HTTP denied other path and resumed blocked asset writes' bob.log
	grep -aFq 'Direct opens closes written read 2 2 8356 192' bob.log
