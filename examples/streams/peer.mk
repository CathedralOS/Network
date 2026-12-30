# Offline replay runs from the repository root. Live verification runs
# inside the disposable bundle directory after the namespace has exited.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
.DEFAULT_GOAL := replay
.PHONY: verify replay

include $(dir $(lastword $(MAKEFILE_LIST)))capture.mk

define inspect_streams
	$(inspect_segments)
	awk -v idle="$$idle" -v tail="$$tail" -v family="$$family" -F '\t' '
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
	        if (idle && client==1 && $$4!=2) {
	            if (!accepted[1] || bytes || $$4!=16 || $$6!=base[1]) bad=1
	            if ($$5==initial[1]+1 && !opened) opened=$$1
	            else if ($$5==initial[1] && opened) { probes++; last_probe=$$1 }
	            else bad=1
	            next
	        }
	        if (idle && !client && $$4==16 && $$5==initial[0]+4) bad=1
	        if (tail && client==1 && bytes && $$5==initial[1]+5) {
	            if ($$4!=24 || $$6!=(base[1]+4)%modulo || $$9!="74776f0a" || length(echoed[1])!=8) bad=1
	            if (original) {
	                if (repair || length(sent[1])!=16) bad=1
	                repair=$$1
	                next
	            }
	            original=$$1
	        }
	        if (bytes) {
	            if (!accepted[client] || bytes!=4 || $$5!=(initial[client]+1+length(sent[client])/2)%modulo) bad=1
	            sent[client]=sent[client] $$9
	            if (client && length(sent[client])==16 && length(echoed[client])!=8) bad=1
	        }
	        if (idle && !client && blocked && $$7!=0) bad=1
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
	    idle && client==1 {bad=1; next}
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
	        if (idle && (!(accepted[1]<opened && opened<last_probe) || probes!=3)) bad=1
	        first_end=(idle ? last_probe : closed[1])
	        # Linux backs off its persist timer. The final zero-window
	        # report can precede the idle timeout. The provider confirms
	        # all 4096 bytes are still queued after reconnect and FIN.
	        overlap=(idle ? syn[1]<last : closed[2]<last)
	        if (!(accepted[0]<blocked && blocked<syn[1] && first_end<syn[2] && overlap)) bad=1
	        for (client=(idle ? 2 : 1);client<=2;client++) {
	            if (sent[client]!=body[client] || echoed[client]!=body[client]) bad=1
	            if (!(accepted[client]<eof[client] && eof[client]<fin[client] && fin[client]<closed[client])) bad=1
	        }
	        if (tail && !(original && original<repair && repair<eof[1])) bad=1
	        if (!bad && tail) print "tail original",original,"probe",repair,"repeated",4
	        if (!bad && idle) print "idle probes",probes,"last probe",last_probe,"reconnected",syn[2]
	        if (!bad) print "slow unique",unique,"repeated",repeated+0,"zero window",blocked,last,"repeated FIN",repeated_fin+0
	        exit bad
	    }' "$$summary.dns" "$$summary" >"$$summary.account"
	if test "$$tail" = 1; then
	    timeout 10 "$$inspect" "$$capture" --tsv frame.time_epoch --where \
	        'tcp.src_port==41901 && tcp.seq==4294967293 && tcp.payload' </dev/null >"$$summary.tail"
	    awk 'NR==2 { first=$$2 } NR==3 { delay=$$2-first }
	        END { if (NR!=3 || delay<=0) exit 1; printf "capture delay %.3f ms\n",1000*delay }' "$$summary.tail" >>"$$summary.account"
	fi
endef

verify:
	@grep -aq 'Network supervisor has no device' streams.log
	grep -aq 'Network reader has no device' streams.log
	grep -aq 'Network stale page dropped and bad command revoked while other window full' streams.log
	idle=$${IDLE:-0}
	tail=$${TAIL:-0}
	if test "$$tail" = 1; then
	    grep -aq 'Network tail probe delivered once without ordinary retries' streams.log
	    awk -v family="$$IP_VERSION" '$$3=="DROP"{count++; if ($$1!=1 || $$2!=(family==4 ? 44 : 64)) bad=1}
	        END{exit bad || count!=1}' streams/drops.log
	fi
	if test "$$idle" = 1; then
	    grep -aq 'Network idle grants released after timeout, close and cancellation' streams.log
	    grep -aq 'Network idle timeout followed by one approved reconnection' streams.log
	    awk -v family="$$IP_VERSION" '$$3=="DROP"{count++; if ($$1!=3 || $$2!=(family==4 ? 120 : 180)) bad=1}
	        END{exit bad || count!=1}' streams/drops.log
	else
	    grep -aq 'Network stream grants released after two closes and one cancellation' streams.log
	    grep -aq 'Network stream short writes and reads verified on two connections' streams.log
	fi
	if test "$$idle:$$tail" = 0:0; then
	    grep -aq 'Network stream suffix and extra read denied' streams.log
	    grep -aq 'Network stream allowance exhausted across two connections' streams.log
	    grep -aq 'Network limited streams 4 224 16 16' streams.log
	fi
	grep -aq 'Network stream reader cancelled' streams.log
	grep -aq 'Cathedral kernel: initial program stopped: Returned(0)' streams.log
	test "$$(cat streams/request)" = hold
	inspect="$$NETWORK/build/inspect/inspect"
	family="$$IP_VERSION"
	capture=streams.pcap
	summary=streams/segments.tsv
	$(inspect_streams)
	$(verify_segments)
	cat "$$summary.account"
	echo 'PASS: two device-free readers, short writes, reconnect, withheld credit and cancellation'

replay:
	@inspect=build/inspect/inspect
	for profile in normal limited idle tail; do
	    idle=0; tail=0
	    case "$$profile" in
	        idle) idle=1;;
	        tail) tail=1;;
	    esac
	    for family in 4 6; do
	        capture="examples/streams/ipv$$family.pcap"
	        summary="build/streams-$$family.tsv"
	        if test "$$profile" != normal; then
	            capture="examples/streams/$$profile-$$family.pcap"
	            summary="build/streams-$$profile-$$family.tsv"
	        fi
	        if test "$$profile" = limited; then
	            gzip -dc "$$capture.gz" >"$$summary.pcap"
	            capture="$$summary.pcap"
	        fi
	        $(inspect_streams)
	    done
	done
