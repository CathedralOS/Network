# Offline replay runs at the repository root. Live checks run from
# the isolated bundle directory after the namespace has terminated.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
.DEFAULT_GOAL := replay
.PHONY: verify replay

include $(dir $(lastword $(MAKEFILE_LIST)))../capture.mk

define check_workers
	$(inspect_segments)
	awk -F '\t' -v family="$$family" '
	    BEGIN {
	        modulo=4294967296
	        request[1]="4f4e450a"; request[2]="54574f0a"; request[3]="454e440a"
	        reply[1]="6f6e652d6f6b0d0a"; reply[2]="74776f2d6f6b0d0a"; reply[3]="656e642d6f6b0d0a"
	    }
	    FNR==1 {next}
	    NR==FNR {
	        if ($$6!=2) bad=1
	        if (++dns==1) {question=$$2; if ($$3!="" || $$4!="" || $$5!="") bad=1; next}
	        if ($$2!=question || (family==4 ? $$3!=167772674 : $$4!="2306139568115613696" || $$5!=2)) bad=1
	        answer=$$1
	        next
	    }
	    {
	        outgoing=$$2==18185
	        port=outgoing ? $$3 : $$2
	        if (!held) held=port
	        worker=(port==held ? 0 : port-28200)
	        if ($$8!=2 || (!outgoing && $$3!=18185) || (port!=held && (worker<1 || worker>3))) bad=1
	        bytes=length($$9)/2
	    }
	    $$4==2 {
	        if (outgoing || syn[worker] || bytes) bad=1
	        syn[worker]=$$1
	        start[worker]=($$5+1)%modulo
	        next
	    }
	    $$4==18 {
	        if (!outgoing || !syn[worker] || accepted[worker] || $$6!=start[worker] || bytes) bad=1
	        accepted[worker]=$$1
	        base[worker]=($$5+1)%modulo
	        next
	    }
	    !accepted[worker] {bad=1; next}
	    !worker && outgoing {
	        if (bytes || $$5!=base[0] || reset || ($$4!=16 && $$4!=20)) bad=1
	        if ($$4==20) reset=$$1
	        if ($$7==0 || reset) {
	            if ($$6!=(start[0]+4100)%modulo) bad=1
	            if (!reset && !blocked) blocked=$$1
	        }
	        next
	    }
	    !worker {
	        if ($$4!=16 && $$4!=24) bad=1
	        if (!bytes) next
	        offset=($$5+modulo-start[0])%modulo
	        if (offset+bytes>4100 || $$6!=base[0]) bad=1
	        if (offset==0 ? $$9!="484f4c44" : offset<4 || $$9 ~ /[^0]/) bad=1
	        for (position=offset;position<offset+bytes;position++) {
	            if (seen[position]++) repeated++
	            else unique++
	        }
	        next
	    }
	    $$4!=16 && $$4!=17 && $$4!=24 && $$4!=25 {bad=1; next}
	    !outgoing {
	        if (bytes) {
	            if ($$5!=start[worker] || $$9!=request[worker] || $$6!=base[worker]) bad=1
	            if (!received[worker]) received[worker]=$$1
	            else repeated+=bytes
	        }
	        if ($$4%2) {
	            if (($$5+bytes)%modulo!=(start[worker]+4)%modulo) bad=1
	            if (!eof[worker]) eof[worker]=$$1
	        }
	        if ($$4==16 && fin[worker] && $$6==(base[worker]+9)%modulo && $$5==(start[worker]+5)%modulo) closed[worker]=$$1
	        next
	    }
	    bytes {
	        if (!eof[worker] || bytes!=4 || $$5!=(base[worker]+length(sent[worker])/2)%modulo || $$6!=(start[worker]+5)%modulo) bad=1
	        sent[worker]=sent[worker] $$9
	    }
	    $$4%2 {
	        if (($$5+bytes)%modulo!=(base[worker]+8)%modulo || $$6!=(start[worker]+5)%modulo) bad=1
	        fin[worker]=$$1
	    }
	    END {
	        if (dns!=2 || !answer || answer>=syn[0] || unique!=4100 || !(accepted[0]<blocked && blocked<syn[1])) bad=1
	        for (worker=1;worker<=3;worker++) {
	            if (sent[worker]!=reply[worker] || !(accepted[worker]<received[worker] && received[worker]<=eof[worker] && eof[worker]<fin[worker] && fin[worker]<closed[worker])) bad=1
	            if (worker>1 && closed[worker-1]>=syn[worker]) bad=1
	        }
	        if (!(received[2]<reset && reset<eof[2])) bad=1
	        if (!bad) print syn[0],blocked,syn[1],closed[1],syn[2],reset,closed[2],syn[3],closed[3],repeated+0
	        exit bad
	    }
	' "$$summary.dns" "$$summary" >"$$summary.account"
	echo "PASS: IPv$$family incoming workers $$(cat "$$summary.account")"
endef

verify:
	@for marker in \
	    'Network supervisor has no device' \
	    'Network reader has no device' \
	    'Network held worker paused after four bytes' \
	    'Network first reply closed while held receive window full' \
	    'Network held socket reset with second reply pending' \
	    'Network incoming grants released after three closes and one cancellation' \
	    'Network three half-closed requests answered' \
	    'Network held worker cancelled its own flow' \
	    'Cathedral kernel: initial program stopped: Returned(0)'; do
	    grep -aFq "$$marker" streams.log
	done
	awk '$$1=="ESTAB" && $$3==4096 && $$0 ~ /timer:\(persist,/ {held++} END {exit held!=1}' streams/held.txt
	test ! -s streams/held.bytes
	grep -Fq 'Connection reset by peer' streams/held.error
	printf 'one-ok\r\n' | cmp - streams/reply-28201
	printf 'two-ok\r\n' | cmp - streams/reply-28202
	printf 'end-ok\r\n' | cmp - streams/reply-28203
	inspect="$$NETWORK/build/inspect/inspect"
	family="$$IP_VERSION"
	capture=streams.pcap
	summary=streams/incoming.tsv
	$(check_workers)
	$(verify_segments)
	echo 'PASS: device-free workers, Linux persist, three half-closes and one reset'

replay:
	@inspect=build/inspect/inspect
	for family in 4 6; do
	    capture="examples/streams/incoming/ipv$$family.pcap"
	    summary="build/incoming-$$family.tsv"
	    $(check_workers)
	done
