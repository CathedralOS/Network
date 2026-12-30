# The resolver is a single peer and tuple. Prove a complete matched TC
# before the SYN and byte-identical retry, then one length-framed answer.
define check_dns_tcp
	case "$$mode" in
	    resources|alternate|truncated|oversize|silence) ;;
	    *) exit 1;;
	esac
	inspect --tsv udp.src_port,udp.dst_port,dns.id,dns.flags.truncated,dns.qtype,udp.checksum_status,udp.payload \
	    --where 'udp.src_port=53 || udp.dst_port=53' >"$$out.udp"
	inspect --tsv frame.number --where \
	    "((udp.dst_port=53 || tcp.dst_port=53) && !(ipv$$family.src==$$guest && ipv$$family.dst==$$peer)) || ((udp.src_port=53 || tcp.src_port=53) && !(ipv$$family.src==$$peer && ipv$$family.dst==$$guest))" >"$$out.other"
	test "$$(wc -l <"$$out.other")" = 1
	awk -F '\t' -v family="$$family" '
	    NR==2 {
	        identifier=$$4
	        kind=family==4 ? 1 : 28
	        suffix="0001000000000000056f6d65676107696e76616c696400" sprintf("%04x",kind) "0001"
	        query=sprintf("%04x",identifier) "0100" suffix
	        reply=sprintf("%04x",identifier) "8380" suffix
	        if ($$2!=41674 || $$3!=53 || $$4=="" || $$5!="0" || $$6!=kind || $$7!=2 || $$8!=query) bad=1
	    }
	    NR==3 {
	        if ($$2!=53 || $$3!=41674 || $$4!=identifier || $$5!=1 || $$6!=kind || $$7!=2 || $$8!=reply) bad=1
	        print $$1,identifier,kind,query,reply
	    }
	    END {exit bad || NR!=3}
	' "$$out.udp" >"$$out.question"
	read -r tc identifier kind query truncated <"$$out.question"
	inspect --tsv tcp.src_port,tcp.dst_port,tcp.flags,tcp.checksum_status,tcp.payload,tcp.seq,tcp.ack,tcp.checksum --where tcp >"$$out.wire"
	awk -F '\t' -v tc="$$tc" -v question="001f$$query" -v truncated="001f$$truncated" -v mode="$$mode" '
	    NR==1 {next}
	    {
	        if ($$1<=tc || $$5!=2) bad=1
	        if ($$2!=53 && $$3!=53) {
	            if (mode!="resources" || !closed) bad=1
	            web++
	            next
	        }
	        client=$$2==41674 && $$3==53
	        if ((!client && ($$2!=53 || $$3!=41674)) || int($$4/4)%2) bad=1
	        if ($$4==2) {
	            if (syn++ || !client || $$8 || $$6!="") bad=1
	            expected[1]=($$7+1)%4294967296
	            next
	        }
	        if ($$4==18) {
	            if (client || !syn || connected++ || $$8!=expected[1] || $$6!="") bad=1
	            expected[0]=($$7+1)%4294967296
	            next
	        }
	        # Local refusal releases the socket without an active FIN.
	        # Linux may retransmit the same unacknowledged terminal segment.
	        if (!client && $$4%2 && (mode=="truncated" || mode=="oversize")) {
	            signature=substr($$0,length($$1)+1)
	            if (fin[0]) {
	                if (signature!=terminal || ++repeats>3) bad=1
	                next
	            }
	            terminal=signature
	        }
	        if (!connected || int($$4/16)%2!=1 || $$7!=expected[client]) bad=1
	        if ($$6!="") {
	            if (fin[client]) bad=1
	            if (client) sent=sent $$6
	            else {
	                if (sent!=question) bad=1
	                reply=reply $$6
	            }
	        }
	        expected[client]=($$7+length($$6)/2+$$4%2)%4294967296
	        if ($$4%2 && fin[client]++) bad=1
	        if (fin[1] && fin[0] && $$8==expected[!client] && $$4==16) closed=1
	    }
	    END {
	        if (!connected || sent!=question) bad=1
	        if (mode=="oversize") bad=bad || reply!="04b1"
	        if (mode=="truncated") bad=bad || reply!=truncated
	        if (mode=="silence") bad=bad || reply!=""
	        if (mode=="resources" || mode=="alternate") {
	            if (!closed || !reply || (mode=="resources" && !web)) bad=1
	        }
	        if (!bad) print repeats+0
	        exit bad
	    }
	' "$$out.wire" >"$$out.fin-retries"
	inspect --decode dns 53 --tsv dns.id,dns.qtype,dns.flags.truncated,dns.tcp.start_packet,dns.response_to,dns.answer.a,dns.answer.aaaa.high,dns.answer.aaaa.low,dns.answer.ttl >"$$out.stream"
	awk -F '\t' -v mode="$$mode" -v identifier="$$identifier" -v kind="$$kind" '
	    NR>1 && ($$2!=identifier || $$3!=kind) {bad=1}
	    NR==2 {query=$$1; if ($$4!="0" || $$6!="") bad=1}
	    NR==3 {
	        if ($$6!=query || $$5<=query) bad=1
	        if (mode=="truncated") {
	            if ($$4!=1 || $$10!="") bad=1
	        } else {
	            end=mode=="alternate" ? 9 : 2
	            if ($$4!="0" || $$10!=60 || (kind==1 ? $$7!=167772672+end : $$8!="2306139568115613696" || $$9!=end)) bad=1
	        }
	    }
	    END {exit bad || NR!=((mode=="oversize" || mode=="silence") ? 2 : 3)}
	' "$$out.stream"
	echo "PASS: $$mode IPv$$family DNS $$identifier, UDP TC in packet $$tc and one TCP question, $$(cat "$$out.fin-retries") repeated FINs"
endef

# Cross-check the inspector's correlation against TShark and the guest
# serial log. The accepted TCP response is still subject to app policy.
define verify_dns_tcp
	test "$$(grep -ac 'Network DNS TCP' "$$mode.log")" = 1
	grep -aq 'Network closed flow denied' "$$mode.log"
	grep -aq 'Network supervisor has no device' "$$mode.log"
	if grep -aq 'Network DNS question retransmitted' "$$mode.log"; then exit 1; fi
	kind_name=A
	answer=$$peer
	if test "$$family" = 6; then kind_name=AAAA; fi
	case "$$mode" in
	    resources)
	        grep -aq "Network DNS $$kind_name answer matched" "$$mode.log";;
	    alternate)
	        if test "$$family" = 6; then answer=2001:db8:1::9; else answer=10.0.2.9; fi
	        grep -aq 'Network DNS destination refused' "$$mode.log";;
	    truncated|oversize)
	        grep -aq 'Network DNS TCP refused and socket released' "$$mode.log";;
	    silence)
	        grep -aq 'Network DNS TCP expired and socket released' "$$mode.log";;
	    *) exit 1;;
	esac
	if test "$$mode" = resources || test "$$mode" = alternate; then
	    grep -aq 'Network DNS TCP answer verified and socket released' "$$mode.log"
	    grep -Fq "query[$$kind_name] omega.invalid" "$$mode-dns.log"
	    grep -Fq "config omega.invalid is $$answer" "$$mode-dns.log"
	fi
	timeout 12 tshark -n -r "$$capture" -o tcp.check_checksum:TRUE -o udp.check_checksum:TRUE \
	    -Y 'dns && (udp.port==53 || tcp.port==53) && dns.id' -Tfields \
	    -e frame.number -e dns.id -e dns.flags.response -e dns.flags.truncated -e dns.qry.name \
	    -e dns.qry.type -e dns.a -e dns.aaaa -e dns.response_to </dev/null >"$$out.dns-tshark"
	awk -F '\t' -v expected="$$(printf '0x%04x' "$$identifier")" -v kind="$$kind" -v tc="$$tc" -v answer="$$answer" -v mode="$$mode" '
	    $$2!=expected || $$5!="omega.invalid" || $$6!=kind {bad=1}
	    NR==1 || NR==3 {
	        start=$$1
	        if ($$3!="False" || $$4!="False" || $$7!="" || $$8!="" || $$9!="") bad=1
	    }
	    NR==2 || NR==4 {
	        truncated=NR==2 || mode=="truncated"
	        if ($$3!="True" || $$4!=(truncated ? "True" : "False") || $$9!=start) bad=1
	        if (NR==2 && $$1!=tc) bad=1
	        if (truncated ? $$7!="" || $$8!="" : (kind==1 ? $$7 : $$8)!=answer) bad=1
	    }
	    END {exit bad || NR!=((mode=="oversize" || mode=="silence") ? 3 : 4)}
	' "$$out.dns-tshark"
	if test "$$mode" != resources; then
	    test -f "$$mode/access.log" && test ! -s "$$mode/access.log" || exit 1
	    if grep -aq 'Network reader has no device' "$$mode.log"; then exit 1; fi
	    status=13
	    if test "$$mode" = alternate; then status=12; fi
	    grep -aq "Cathedral kernel: initial program stopped: Returned($$status)" "$$mode.log"
	    exit 0
	fi
endef
