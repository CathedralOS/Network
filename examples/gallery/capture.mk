# Verify a direct TAP capture in a fresh directory containing the site.
# Pull all completed objects through Network. On cancellation inspect
# only contiguous bytes observed on the wire and require export refusal.
capture:
	@inspect() {
	    timeout 12 "$$NETWORK/build/inspect/inspect" "$$CAPTURE" "$$@" </dev/null
	}
	export LC_ALL=C
	case "$$IP_VERSION" in
	    4) guest=10.0.2.15; peer=10.0.2.2;;
	    6) guest=2001:db8:1::15; peer=2001:db8:1::2;;
	    *) exit 1;;
	esac
	# Neither a document nor a refused URL may cause a second resolution.
	inspect --tsv dns.id,dns.answer.a,dns.answer.aaaa.high,dns.answer.aaaa.low,udp.checksum_status --where dns >dns.tsv
	inspect --tsv dns.id --where "dns.qname=omega.invalid" >questions.tsv
	test "$$(wc -l <questions.tsv)" = 3
	awk -F '\t' -v family="$$IP_VERSION" '
	    NR>1 && $$6!=2 {bad=1}
	    NR==2 {question=$$2; if ($$3!="" || $$4!="" || $$5!="") bad=1}
	    NR==3 {if ($$2!=question || (family==4 ? $$3!=167772674 : $$4!="2306139568115613696" || $$5!=2)) bad=1}
	    END {exit bad || NR!=3}
	' dns.tsv
	inspect --tsv tcp.src_port --where \
	    "tcp && !((ipv$$IP_VERSION.src==$$guest && ipv$$IP_VERSION.dst==$$peer) || (ipv$$IP_VERSION.src==$$peer && ipv$$IP_VERSION.dst==$$guest))" >other.tsv
	test "$$(wc -l <other.tsv)" = 1
	inspect --tsv tcp.src_port,tcp.dst_port,tcp.flags,tcp.seq,tcp.ack,tcp.checksum_status,tcp.payload,tcp.window --where tcp >packets.tsv
	awk -F '\t' -v mode="$$MODE" '
	    NR==1 {next}
	    {
	        port=$$2==18184 ? $$3 : $$2
	        client=port==$$2
	        amount=length($$8)/2
	        if ((port!=41910 && port!=41911) || (client ? $$3 : $$2)!=18184 || $$7!=2 || int($$4/4)%2) bad=1
	        if (client && (amount>32 || $$9>4096)) bad=1
	        if ($$4==2) {
	            if (!client || syn[port] || amount || $$6!=0) bad=1
	            syn[port]=$$1
	            initial[port]=($$5+1)%4294967296
	            next
	        }
	        if ($$4==18) {
	            if (client || !syn[port] || started[port] || amount || $$6!=initial[port]) bad=1
	            if (accepted[port] && server[port]!=($$5+1)%4294967296) bad=1
	            accepted[port]=$$1
	            server[port]=($$5+1)%4294967296
	            next
	        }
	        if (!accepted[port]) bad=1
	        started[port]=1
	        if (client && port==41910) {
	            if ($$9==0 && !zero) zero=$$1
	            if ($$9>0 && zero && !opened) opened=$$1
	        }
	        if (port==41911 && zero && !opened && amount) {
	            if (client) writes++
	            else reads++
	        }
	        if ($$4%2) {
	            if (client) {
	                if (!ended[port]) bad=1
	                fin[port]=$$1
	                ack[port]=($$5+amount+1)%4294967296
	            } else ended[port]=$$1
	        }
	        if (!client && $$4==16 && fin[port] && $$6==ack[port]) closed[port]=$$1
	        if (port==41910 && (mode=="preview" || mode=="blocked" || mode=="duplicate") && amount) {
	            relative=($$5-(client ? initial[port] : server[port])+4294967296)%4294967296
	            # Direct capture. Permit a repeated prefix only if its bytes match.
	            known=length(stream[client])/2
	            if (relative>known) bad=1
	            overlap=known-relative
	            if (overlap>amount) overlap=amount
	            if (overlap && substr(stream[client],relative*2+1,overlap*2)!=substr($$8,1,overlap*2)) bad=1
	            stream[client]=stream[client] substr($$8,overlap*2+1)
	        }
	    }
	    END {
	        cancelled=mode=="preview" || mode=="blocked" || mode=="duplicate"
	        if (!started[41910] || !closed[41911]) bad=1
	        if (cancelled ? ended[41910] || fin[41910] : !closed[41910]) bad=1
	        if ((mode=="blocked" || mode=="duplicate") ? zero : !zero || !reads || !writes) bad=1
	        if (cancelled ? opened : !opened) bad=1
	        if (cancelled) {
	            print stream[1] >"41910.sent"
	            print stream[0] >"41910.received"
	        }
	        print syn[41910] >"41910.syn"
	        print syn[41911] >"41911.syn"
	        print zero+0,opened+0,writes+0,reads+0
	        exit bad
	    }' packets.tsv >window
	cat window
	: >expected.log
	: >accounts
	hex() { od -An -tx1 -v | tr -d ' \n'; }
	for port in 41910 41911; do
	    first=$$(cat "$$port.syn")
	    count=$$(wc -l <"$$port.paths")
	    cancelled=0
	    if test "$$port" = 41910 && { test "$$MODE" = preview || test "$$MODE" = blocked || test "$$MODE" = duplicate; }; then cancelled=1; fi
	    request=0
	    : >"$$port.expected"
	    while read -r path; do
	        request=$$((request+1))
	        close=-
	        if test "$$request" = "$$count" && test "$$cancelled" = 0; then close=close; fi
	        {
	            printf 'GET %s HTTP/1.1\r\nHost: omega.invalid:18184\r\nAccept-Encoding: identity\r\n' "$$path"
	            if test "$$close" = close; then printf 'Connection: close\r\n'; fi
	            printf '\r\n'
	        } >>"$$port.expected"
	        size=$$(wc -c <"site$$path")
	        echo "$$port|$$request|GET $$path HTTP/1.1|omega.invalid:18184|200|$$size|identity|$$close" >>expected.log
	        if test "$$cancelled" = 0; then
	            inspect --follow "$$first" --object "$$request" >"$$port.body"
	            cmp "$$port.body" "site$$path"
	        fi
	    done <"$$port.paths"
	    if test "$$cancelled" = 0; then
	        inspect --follow "$$first" --raw-a >"$$port.request"
	        cmp "$$port.expected" "$$port.request"
	        inspect --follow "$$first" --raw-b >"$$port.response"
	        received=$$(wc -c <"$$port.response")
	    else
	        status=0
	        inspect --follow "$$first" --object 1 >refusal.body 2>refusal.log || status=$$?
	        test "$$status" = 9 && test ! -s refusal.body || exit 1
	        test "$$(hex <"$$port.expected")" = "$$(cat "$$port.sent")"
	        bytes=$$(cat "$$port.received")
	        document=$$(hex <site/cards/index.html)
	        [[ "$$bytes" = *0d0a0d0a"$$document"* ]]
	        if test "$$MODE" = duplicate; then
	            [[ "$$bytes" = *"$$(printf '\r\nContent-Type: text/html\r\n' | hex)"* ]]
	            [[ "$$bytes" = *"$$(printf '\r\nContent-Type: text/plain\r\n' | hex)"* ]]
	        fi
	        tail=$${bytes#*"$$document"}
	        if test "$$MODE" = preview; then
	            # Exactly one unconsumed 4096-byte receive ring. Linux
	            # can acknowledge a full write to nginx before peer ACKs.
	            test "$${#tail}" = 8192
	            [[ "$$tail" = *0d0a0d0a* ]]
	            prefix=$${tail#*0d0a0d0a}
	            test "$${#prefix}" -gt 4096
	            [[ "$$(hex <site/cards/preview.svg)" = "$$prefix"* ]]
	        else test -z "$$tail"
	        fi
	        received=$$((($${#bytes}-$${#tail})/2))
	    fi
	    echo "$$(wc -c <"$$port.expected") $$received $$cancelled" >>accounts
	done
