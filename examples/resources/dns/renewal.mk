# Reject DNS traffic for any other name or peer. Tie later HTTP
# connections to answers on the same address family and scope.
define check_renewal
	case "$$mode" in
	    retain|expire|replace|alias) ;;
	    *) exit 1;;
	esac
	inspect --tsv frame.number --where \
	    "(udp.port=53 && !(dns.qname=omega.invalid)) || ((udp.port=53 || tcp) && !((ipv$$family.src==$$guest && ipv$$family.dst==$$peer) || (ipv$$family.src==$$peer && ipv$$family.dst==$$guest)))" >"$$out.other"
	test "$$(wc -l <"$$out.other")" = 1
	inspect --tsv udp.src_port,udp.dst_port,dns.id,dns.flags.response,dns.answer.a,dns.answer.aaaa.high,dns.answer.aaaa.low,dns.answer.ttl,dns.qtype,udp.checksum_status,dns.answers,dns.answer.type \
	    --where 'udp.port=53' >"$$out.udp"
	awk -F '\t' -v mode="$$mode" -v family="$$family" '
	    NR==1 {kind=family==4 ? 1 : 28; next}
	    $$10!=kind || $$11!=2 || $$4=="" {bad=1}
	    NR%2==0 {
	        if ($$2!=41674 || $$3!=53 || $$5!="0" || $$12!=0 || used[$$4]++) bad=1
	        start=$$1
	        id=$$4
	        next
	    }
	    {
	        if ($$2!=53 || $$3!=41674 || $$5!=1 || $$4!=id) bad=1
	        if (mode=="alias") {
	            if ($$12!=2 || $$13!="5," kind || $$9!="60,60") bad=1
	        } else if ($$12!=1 || $$13!=kind || $$9!=(mode=="expire" ? 2 : 60)) bad=1
	        suffix=mode=="replace" && NR==5 ? 9 : 2
	        if (family==4 ? $$6!=167772672+suffix : $$7!="2306139568115613696" || $$8!=suffix) bad=1
	        print start,$$1
	    }
	    END {exit bad || NR!=(mode=="alias" ? 3 : mode=="expire" ? 7 : 5)}
	' "$$out.udp" >"$$out.pairs"
	inspect --tsv tcp.src_port,tcp.dst_port,tcp.flags,tcp.checksum_status --where tcp >"$$out.all"
	awk -v mode="$$mode" '
	    NR==FNR {query[NR]=$$1; answer[NR]=$$2; last=NR; next}
	    FNR==1 {next}
	    {
	        client=$$2==18184 ? $$3 : $$2
	        outgoing=client==$$2
	        if ($$5!=2 || int($$4/4)%2 || (outgoing ? $$3 : $$2)!=18184 || client<41910 || client>41913 || mode=="alias") bad=1
	        if ($$4==2) {
	            if (!outgoing || syn[client]) bad=1
	            syn[client]=$$1
	        }
	        if (!syn[client]) bad=1
	        if ($$4%2) fin[client,outgoing]=1
	        if (!outgoing && $$4==16 && fin[client,0] && fin[client,1]) closed[client]=$$1
	    }
	    END {
	        if (mode!="alias") {
	            if (syn[41910]<=answer[1] || syn[41911]<=answer[1] || !closed[41910] || !closed[41911]) bad=1
	            if (mode=="expire" && (query[2]<=closed[41910] || query[2]<=closed[41911] || syn[41912]<=answer[2])) bad=1
	            if (syn[41912]<=closed[41910] || syn[41912]<=closed[41911] || !closed[41912] || query[last]<=closed[41912]) bad=1
	            if (mode=="replace" ? syn[41913]!=0 : syn[41913]<=answer[last] || !closed[41913]) bad=1
	            print syn[41912],syn[41913]+0
	        }
	        exit bad
	    }
	' "$$out.pairs" "$$out.all" >"$$out.renewals"
	if test "$$mode" != alias; then
	    read -r theme badge <"$$out.renewals"
	    inspect --follow "$$theme" --raw-a >"$$out.renewed-get"
	    request /theme.css close | cmp - "$$out.renewed-get"
	    inspect --follow "$$theme" --object 1 >"$$out.renewed-body"
	    printf 'body { color: blue }' | cmp - "$$out.renewed-body"
	    if test "$$badge" -gt 0; then
	        inspect --follow "$$badge" --raw-a >"$$out.renewed-badge-get"
	        request '/badge.svg?theme=blue' close | cmp - "$$out.renewed-badge-get"
	        inspect --follow "$$badge" --object 1 >"$$out.renewed-badge"
	        printf '<svg><title>blue</title></svg>' | cmp - "$$out.renewed-badge"
	    fi
	fi
	echo "PASS: $$mode IPv$$family $$(wc -l <"$$out.pairs") DNS queries"
endef

define verify_renewal
	timeout 15 tshark -n -r "$$capture" -Y 'udp.port==53 && dns.flags.response==1' -Tfields \
	    -e frame.number -e dns.response_to -e dns.qry.name -e dns.qry.type -e dns.resp.ttl -e dns.resp.type -e dns.a -e dns.aaaa </dev/null >"$$out.answers"
	awk -F '\t' -v family="$$family" '
	    NR==1 {next}
	    NR%2==0 {start=$$1; next}
	    {
	        address=family==4 ? ($$6==167772674 ? "10.0.2.2" : "10.0.2.9") : ($$8==2 ? "2001:db8:1::2" : "2001:db8:1::9")
	        print $$1 "\t" start "\tomega.invalid\t" $$10 "\t" $$9 "\t" $$13 "\t" (family==4 ? address "\t" : "\t" address)
	    }
	' "$$out.udp" | cmp - "$$out.answers"
	if test "$$mode" = alias; then
	    grep -aq 'Network DNS direct answer refused' "$$mode.log"
	    grep -aq 'Cathedral kernel: initial program stopped: Returned(13)' "$$mode.log"
	    grep -Fq 'omega.invalid is <CNAME>' "$$mode-dns.log"
	    test -f "$$mode/access.log" && test ! -s "$$mode/access.log" || exit 1
	    if grep -aq 'Network reader has no device' "$$mode.log"; then exit 1; fi
	    exit 0
	fi
	test "$$(grep -ac 'Network DNS parent grant replaced' "$$mode.log")" = 1
	if test "$$mode" = expire; then
	    grep -aq 'Network DNS direct answer expired' "$$mode.log"
	    if grep -aq 'Network DNS direct answer reused' "$$mode.log"; then exit 1; fi
	else
	    test "$$(grep -ac 'Network DNS direct answer reused' "$$mode.log")" = 1
	fi
	if test "$$mode" = replace; then
	    grep -aq 'Network DNS direct answer refused' "$$mode.log"
	    grep -aq 'Network DNS destination refused' "$$mode.log"
	    test "$$(grep -ac 'Network renewed HTTP resource verified' "$$mode.log")" = 1
	else
	    test "$$(grep -ac 'Network renewed HTTP resource verified' "$$mode.log")" = 2
	    test "$$(grep -ac 'Network renewed HTTP session released' "$$mode.log")" = 2
	fi
	awk -v mode="$$mode" '/^Network DNS lifetime / {
	    round++
	    if (NF!=9 || $$4==0 || $$5<=$$4 || $$8<$$4 || $$9!=round-1) bad=1
	    if (round==1 && mode=="expire" && ($$5-$$4!=2000 || $$6<$$5 || $$7-$$6!=2000)) bad=1
	    if (round==1 && mode!="expire" && ($$5-$$4!=60000 || $$6!=$$4 || $$7!=$$5 || $$8>=$$7)) bad=1
	    if (round==2 && mode=="replace" && ($$6!=0 || $$7!=0)) bad=1
	    if (round==2 && mode!="replace" && ($$6<=$$4 || $$6>$$8 || $$7<=$$8)) bad=1
	} END {exit bad || !round || round>2 || (round!=2 && mode!="replace")}' "$$mode.log"
endef
