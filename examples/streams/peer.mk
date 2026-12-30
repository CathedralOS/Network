# Offline replay runs from the repository root. Live verification runs
# inside the disposable bundle directory after the namespace has exited.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
.DEFAULT_GOAL := replay
.PHONY: verify replay

define inspect_streams
	case "$$family" in
	    4) guest=10.0.2.15; peer=10.0.2.2;;
	    6) guest=2001:db8:1::15; peer=2001:db8:1::2;;
	    *) exit 1;;
	esac
	timeout 10 "$$inspect" "$$capture" --tsv dns.id,dns.answer.a,dns.answer.aaaa.high,dns.answer.aaaa.low,udp.checksum_status \
	    --where 'dns.qname=omega.invalid' </dev/null >"$$summary.dns"
	timeout 10 "$$inspect" "$$capture" --tsv tcp.src_port,tcp.dst_port,tcp.flags,tcp.seq,tcp.ack,tcp.window,tcp.checksum_status,tcp.payload \
	    --where tcp </dev/null >"$$summary"
	timeout 10 "$$inspect" "$$capture" --tsv tcp.src_port --where \
	    "tcp && !((ipv$$family.src==$$guest && ipv$$family.dst==$$peer) || (ipv$$family.src==$$peer && ipv$$family.dst==$$guest))" </dev/null >"$$summary.other"
	test "$$(wc -l <"$$summary.other")" = 1
	awk -v family="$$family" -F '\t' '
	    BEGIN {
	        body[1]="6f6e650a74776f0a"; body[2]="736b790a7365610a"
	        initial[0]=285212672; initial[1]=4294967288; initial[2]=570425344
	        modulo=4294967296
	    }
	    FNR==1 {next}
	    FNR==NR {
	        if ($$6!=2) bad=1
	        if (++dns==1) {question=$$2; if ($$3!="" || $$4!="" || $$5!="") bad=1; next}
	        if ($$2!=question || (family==4 ? $$3!=167772674 : $$4!="2306139568115613696" || $$5!=2)) bad=1
	        answer=$$1
	        next
	    }
	    {
	        if ($$8!=2 || int($$4/4)%2) bad=1
	        outgoing=$$2>=41900 && $$2<=41902
	        client=(outgoing ? $$2 : $$3)-41900
	        port=(outgoing ? $$3 : $$2)
	        if (client<0 || client>2 || port!=(client ? 18183 : 18182)) bad=1
	        bytes=length($$9)/2
	    }
	    outgoing {
	        if ($$4==2) {
	            if (syn[client] || $$5!=initial[client]) bad=1
	            syn[client]=$$1
	        }
	        if (bytes) {
	            if (!accepted[client] || bytes!=4 || $$5!=(initial[client]+1+length(sent[client])/2)%modulo) bad=1
	            sent[client]=sent[client] $$9
	            if (client && length(sent[client])==16 && length(echoed[client])!=8) bad=1
	        }
	        if (!client && $$7==0) {
	            if ($$6!=(base[0]+4320)%modulo) bad=1
	            if (!blocked) blocked=$$1
	            last=$$1
	        }
	        if ($$4%2) {
	            if (!client || fin[client] || $$5!=(initial[client]+9)%modulo || $$6!=(base[client]+9)%modulo) bad=1
	            fin[client]=$$1
	        }
	        next
	    }
	    $$4==18 {
	        if (!syn[client] || accepted[client] || $$6!=(initial[client]+1)%modulo) bad=1
	        accepted[client]=$$1
	        base[client]=($$5+1)%modulo
	        next
	    }
	    !client {
	        if ($$4%2 || $$9 ~ /[^0]/) bad=1
	        if (bytes) {
	            start=($$5+modulo-base[0])%modulo
	            if (!accepted[0] || start+bytes>4320) bad=1
	            for (offset=start;offset<start+bytes;offset++) {
	                if (seen[offset]++) repeated++
	                else unique++
	            }
	        }
	        next
	    }
	    {
	        if (bytes) {
	            if ($$5!=(base[client]+length(echoed[client])/2)%modulo) bad=1
	            echoed[client]=echoed[client] $$9
	        }
	        if ($$4%2) {
	            if (($$4!=17 && !($$4==25 && bytes)) || $$6!=(initial[client]+9)%modulo || ($$5+bytes)%modulo!=(base[client]+8)%modulo) bad=1
	            if (eof[client]) {
	                # Linux may repeat a standalone FIN before its ACK arrives.
	                if (bytes || fin[client]) bad=1
	                repeated_fin++
	            } else eof[client]=$$1
	        }
	        if ($$4==16 && fin[client] && $$6==(initial[client]+10)%modulo) closed[client]=$$1
	    }
	    END {
	        if (dns!=2 || !answer || answer>=syn[0] || sent[0]!="686f6c64" || unique!=4320) bad=1
	        if (!(accepted[0]<blocked && blocked<syn[1] && closed[1]<syn[2] && closed[2]<last)) bad=1
	        for (client=1;client<=2;client++) {
	            if (sent[client]!=body[client] || echoed[client]!=body[client]) bad=1
	            if (!(accepted[client]<eof[client] && eof[client]<fin[client] && fin[client]<closed[client])) bad=1
	        }
	        if (!bad) print "slow unique",unique,"repeated",repeated+0,"zero window",blocked,last,"repeated FIN",repeated_fin+0
	        exit bad
	    }' "$$summary.dns" "$$summary" >"$$summary.account"
endef

verify:
	@grep -aq 'Network supervisor has no device' streams.log
	grep -aq 'Network reader has no device' streams.log
	grep -aq 'Network stream grants released after two closes and one cancellation' streams.log
	grep -aq 'Network stale page dropped and bad command revoked while other window full' streams.log
	grep -aq 'Network stream short writes and reads verified on two connections' streams.log
	grep -aq 'Network stream reader cancelled' streams.log
	grep -aq 'Cathedral kernel: initial program stopped: Returned(0)' streams.log
	test "$$(cat streams/request)" = hold
	inspect="$$NETWORK/build/inspect/inspect"
	family="$$IP_VERSION"
	capture=streams.pcap
	summary=streams/segments.tsv
	$(inspect_streams)
	timeout 10 tshark -r "$$capture" -o tcp.check_checksum:TRUE -Y tcp -Tfields -e frame.number -e tcp.srcport -e tcp.dstport -e tcp.flags \
	    -e tcp.seq_raw -e tcp.ack_raw -e tcp.window_size_value -e tcp.checksum.status -e tcp.payload </dev/null |
	    while IFS=$$'\t' read -r packet source destination flags sequence ack window checksum payload; do
	        test "$$checksum" = 1
	        printf '%s\t%s\t%s\t%d\t%s\t%s\t%s\t2\t%s\n' "$$packet" "$$source" "$$destination" "$$flags" "$$sequence" "$$ack" "$$window" "$$payload"
	    done >streams/tshark.tsv
	tail -n +2 "$$summary" | cmp - streams/tshark.tsv
	cat "$$summary.account"
	echo 'PASS: two device-free readers, short writes, reconnect, withheld credit and cancellation'

replay:
	@inspect=build/inspect/inspect
	for family in 4 6; do
	    capture="examples/streams/ipv$$family.pcap"
	    summary="build/streams-$$family.tsv"
	    $(inspect_streams)
	done
