SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
.PHONY: prepare verify

prepare:
	@mkdir site
	printf 'pong' >site/fast
	case "$$MODE" in
	    allowed|refused|conflict|stream|pressure|ambiguous) printf s;;
	    cancelled) printf c;;
	    expired) printf t;;
	    stale) printf x;;
	    disconnected) printf d;;
	    *) exit 1;;
	esac >site/slow
	printf 's%.0s' {1..8191} >>site/slow
	case "$$MODE" in
	    stream|pressure|ambiguous)
	        if test "$$MODE" = ambiguous; then : >site/duplicate; fi
	        {
	            printf 'id: first\nevent: progress\ndata: started\n\n:'
	            printf 'pulse%.0s' {1..29}
	            if test "$$MODE" = pressure; then printf 'pulse%.0s' {1..50}; fi
	            printf '\nid: second\ndata: left\ndata: right\n\n'
	        } >site/feed.sse;;
	esac

verify:
	@log="../$$MODE.log"
	check() { grep -aFq "$$1" "$$log"; }
	line() { grep -anF "$$1" "$$log" | cut -d: -f1; }
	queries=1
	if test "$${TRANSPORT:-}" = tap && test "$$MODE" = pressure; then
	    queries=2
	    check 'Network DNS question retransmitted'
	    awk '$$3 == "DROP" { if ($$1 != 1 || $$2 <= 0) exit 1; seen[$$4]++ } END { if (seen["udp"] != 1 || seen["tcp"] != 1) exit 1 }' drops.log
	fi
	capture="../$$MODE.pcap"
	fields() {
	    timeout 10 tshark -r "$$capture" -o ip.check_checksum:TRUE -o udp.check_checksum:TRUE -o tcp.check_checksum:TRUE -Y "$$1" -Tfields -e "$$2" </dev/null
	}
	if test "$${TRANSPORT:-}" = tap && test "$${IP_VERSION:-4}" = 6; then
	    grep -Fq 'RTR-SOLICIT(guest-tap)' "../$$MODE-dns.log"
	    grep -Fq 'RTR-ADVERT(guest-tap) 2001:db8:1::' "../$$MODE-dns.log"
	    fields 'ip || arp || (icmpv6 && !(icmpv6.checksum.status == 1))' frame.number >unexpected.tsv
	    test ! -s unexpected.tsv
	    fields 'icmpv6.type == 133 && ipv6.src == :: && eth.src == 52:54:00:12:34:56' frame.number >router-request.tsv
	    fields 'icmpv6.type == 134 && ipv6.src == fe80::2 && eth.src == 52:55:0a:00:02:02' frame.number >router-advert.tsv
	    fields 'icmpv6.type == 135 && ipv6.src == :: && icmpv6.nd.ns.target_address == 2001:db8:1::15 && eth.src == 52:54:00:12:34:56' frame.number >probes.tsv
	    test "$$(wc -l <probes.tsv)" = 1
	    test "$$(head -1 router-request.tsv)" -lt "$$(cat probes.tsv)"
	    test "$$(head -1 router-advert.tsv)" -lt "$$(cat probes.tsv)"
	    if test "$$MODE" = conflict; then
	        check 'Network IPv6 duplicate address refused'
	        check 'Cathedral kernel: initial program stopped: Returned(102)'
	        if check 'Network SLAAC and duplicate address detection verified' || check 'Network reader has no device'; then exit 1; fi
	        fields 'icmpv6.type == 136 && eth.src == 52:55:0a:00:02:02 && icmpv6.nd.na.target_address == 2001:db8:1::15' frame.number >duplicate.tsv
	        test "$$(cat probes.tsv)" -lt "$$(head -1 duplicate.tsv)"
	        fields 'dns || tcp || (ipv6.src == 2001:db8:1::15 && eth.src == 52:54:00:12:34:56)' frame.number >after-conflict.tsv
	        test ! -s after-conflict.tsv
	        test ! -s access.log
	        exit 0
	    fi
	    check 'Network SLAAC and duplicate address detection verified'
	    answer=2001:db8:1::2
	    if test "$$MODE" = refused; then answer=2001:db8:1::9; fi
	    fields 'dns.flags.response == 0 && ipv6.src == 2001:db8:1::15 && dns.qry.type == 28' frame.number >queries.tsv
	    fields "dns.flags.response == 1 && ipv6.src == 2001:db8:1::2 && dns.aaaa == $$answer" frame.number >answers.tsv
	    test "$$(cat probes.tsv)" -lt "$$(head -1 queries.tsv)"
	    test "$$(wc -l <queries.tsv)" = "$$queries"
	    test "$$(wc -l <answers.tsv)" = 1
	    if test "$$MODE" = refused; then
	        fields 'tcp' frame.number >refused.tsv
	        test ! -s refused.tsv
	    fi
	fi
	query=A
	if test "$${IP_VERSION:-4}" = 6; then query=AAAA; fi
	test "$$(grep -Fc "query[$$query] omega.invalid" "../$$MODE-dns.log")" = "$$queries"
	if test "$$MODE" = refused; then
	    check 'Network DNS destination refused'
	    check 'Cathedral kernel: initial program stopped: Returned(12)'
	    if check 'Network reader has no device'; then exit 1; fi
	    test ! -s access.log
	    exit 0
	fi
	check "Network DNS $$query answer matched"
	check 'Network reader has no device'
	test "$$(grep -ac 'Network TCP recovered omitted GET' "$$log")" = 2
	held=$$(line 'Network reader withholding first page credit')
	interrupted=0
	case "$$MODE" in
	    pressure|ambiguous)
	        interrupted=1
	        verified=$$(line 'Network quick cancellation confirmed')
	        check 'Network delayed body verified after subscription cancellation'
	        test "$$verified" -lt "$$(line 'Network reader resumed')"
	        check 'Cathedral kernel: initial program stopped: Returned(24)';;
	    *) verified=$$(line 'Network quick response verified');;
	esac
	if test "$$MODE" = disconnected; then
	    closed=$$(line 'Network departed reader reclaimed while sibling active')
	    check 'Network both accounts released after reader disconnect'
	else
	    closed=$$(line 'Network fast socket closed while slow credit withheld')
	    check 'Network both accounts released and terminal records acknowledged'
	fi
	test "$$held" -lt "$$closed"
	test "$$closed" -lt "$$verified"
	case "$$MODE" in
	    stream|allowed)
	        if test "$$MODE" = stream; then
	            first=$$(line 'Network shared EventSource first event before completion')
	            test "$$held" -lt "$$first"
	            test "$$first" -lt "$$(line 'Network shared EventSource second event verified')"
	        fi
	        test "$$verified" -lt "$$(line 'Network reader resumed')"
	        check 'Cathedral network: verified'
	        check 'Cathedral kernel: initial program stopped: Returned(0)';;
	    pressure)
	        first=$$(line 'Network shared EventSource first event before completion')
	        test "$$held" -lt "$$first"
	        test "$$first" -lt "$$(line 'Network shared EventSource stopped at 256 bytes')"
	        if check 'Network shared EventSource second event verified'; then exit 1; fi;;
	    ambiguous)
	        check 'Network shared EventSource ambiguous media refused'
	        if check 'Network shared EventSource first event'; then exit 1; fi;;
	    cancelled) check 'Cathedral kernel: initial program stopped: Returned(18)';;
	    expired) check 'Cathedral kernel: initial program stopped: Returned(19)';;
	    stale) check 'Cathedral kernel: initial program stopped: Returned(20)';;
	    disconnected) check 'Cathedral kernel: initial program stopped: Returned(23)';;
	    *) exit 1;;
	esac
	test "$$(wc -l <access.log)" = 2
	fast_body=fast
	if test -s site/feed.sse; then fast_body=feed.sse; fi
	request='GET /fast HTTP/1.1|omega.invalid:18181|200'
	accept='text/event-stream, text/plain|no-cache'
	if test "$$interrupted" = 0; then
	    grep -Fxq "$$request|$$(wc -c <site/"$$fast_body")|$$accept" access.log
	else
	    grep -F "$$request|" access.log | grep -Fq "|$$accept"
	fi
	grep -Fxq 'GET /slow HTTP/1.1|omega.invalid:18181|200|8192|-|-' access.log
	if test -s site/feed.sse; then
	    timeout 10 tshark -r "$$capture" -o http.desegment_body:FALSE -d tcp.port==18181,http \
	        -Y 'http.response && tcp.dstport == 41812' -Tfields -e http.content_type -e http.content_length </dev/null >media.tsv
	    media=text/event-stream
	    if test "$$MODE" = ambiguous; then media+=,text/plain; fi
	    printf '%s\t%s\n' "$$media" "$$(wc -c <site/feed.sse)" | cmp - media.tsv
	fi
	fields '(ip && !(ip.checksum.status == 1)) || (tcp && !(tcp.checksum.status == 1)) || (udp && !(udp.checksum.status == 1))' frame.number >invalid.tsv
	test ! -s invalid.tsv
	fields 'tcp.flags.syn == 1 && tcp.flags.ack == 0' tcp.srcport | sort -u >sources.tsv
	printf '41811\n41812\n' | cmp - sources.tsv
	fields 'tcp.srcport == 41811 && tcp.window_size_value == 0 && tcp.flags.reset == 0' frame.number >zero.tsv
	fields 'tcp.flags.reset == 1' tcp.srcport >reset.tsv
	if test "$$interrupted" = 1; then
	    printf '41812\n' | cmp - reset.tsv
	    fields 'tcp.srcport == 41812 && tcp.flags.reset == 1 && tcp.flags.ack == 1 && tcp.len == 0' frame.number >fast-stop.tsv
	    fields 'tcp.srcport == 41812 && tcp.flags.reset == 1' tcp.seq >fast-seq.tsv
	    printf '133\n' | cmp - fast-seq.tsv
	    fields 'tcp.srcport == 41812 && tcp.flags.reset == 1' tcp.ack >fast-ack.tsv
	    if test "$$MODE" = pressure; then printf '577\n'; else printf '385\n'; fi | cmp - fast-ack.tsv
	else
	    fields 'tcp.srcport == 41812 && tcp.flags.fin == 1' frame.number >fast-stop.tsv
	fi
	if test "$${TRANSPORT:-}" = tap; then
	    if test "$$query" = AAAA; then
	        check 'Network answered IPv6 peer solicitation'
	        fields 'icmpv6.type == 135 && ipv6.src == 2001:db8:1::2 && icmpv6.nd.ns.target_address == 2001:db8:1::15' frame.number >discover.tsv
	        fields 'icmpv6.type == 136 && ipv6.src == 2001:db8:1::15 && eth.dst == 52:55:0a:00:02:02 && icmpv6.nd.na.target_address == 2001:db8:1::15' frame.number >refresh.tsv
	    else
	        check 'Network answered DHCP peer ARP refresh'
	        check 'Network DHCP lease and ARP probes verified'
	        grep -Fq 'DHCPACK(guest-tap) 10.0.2.15 52:54:00:12:34:56' "../$$MODE-dns.log"
	        fields 'dhcp' dhcp.option.dhcp >dhcp.tsv
	        printf '1\n2\n3\n5\n' | cmp - dhcp.tsv
	        fields 'arp.opcode == 1 && arp.src.proto_ipv4 == 0.0.0.0 && arp.dst.proto_ipv4 == 10.0.2.15' frame.number >probes.tsv
	        test "$$(wc -l <probes.tsv)" = 3
	        fields 'dns.flags.response == 0 && ip.src == 10.0.2.15' frame.number >queries.tsv
	        fields 'dns.flags.response == 1 && ip.src == 10.0.2.2' frame.number >answers.tsv
	        fields 'arp.opcode == 1 && arp.src.proto_ipv4 == 10.0.2.2 && arp.dst.proto_ipv4 == 10.0.2.15' frame.number >discover.tsv
	        fields 'arp.opcode == 2 && eth.src == 52:54:00:12:34:56 && eth.dst == 52:55:0a:00:02:02 && arp.src.proto_ipv4 == 10.0.2.15 && arp.dst.proto_ipv4 == 10.0.2.2' frame.number >refresh.tsv
	    fi
	    test "$$(wc -l <queries.tsv)" = "$$queries"
	    test "$$(wc -l <answers.tsv)" = 1
	    fields 'tcp.dstport == 41811 && tcp.len > 0' frame.number >slow-data.tsv
	    test "$$(head -1 slow-data.tsv)" -lt "$$(head -1 discover.tsv)"
	    test "$$(head -1 discover.tsv)" -lt "$$(head -1 refresh.tsv)"
	    test "$$(head -1 refresh.tsv)" -lt "$$(head -1 fast-stop.tsv)"
	    # Linux may wait before sending the last 32 bytes into the
	    # receiver's window. Require pressure before the fast close.
	    fields 'tcp.srcport == 41811 && tcp.window_size_value < 536' frame.number >limited.tsv
	    test "$$(head -1 limited.tsv)" -lt "$$(head -1 fast-stop.tsv)"
	else
	    test "$$(head -1 zero.tsv)" -lt "$$(head -1 fast-stop.tsv)"
	fi
	for port in 41811 41812; do
	    fields "tcp.srcport == $$port && tcp.flags.syn == 1" frame.number >"$$port.syn"
	    if test "$$port" = 41811; then
	        if test "$$MODE" != allowed && test ! -s site/feed.sse; then continue; fi
	        file=slow
	    else file="$$fast_body"
	    fi
	    status=0
	    timeout 10 "$$NETWORK/build/inspect/inspect" "$$capture" --follow "$$(head -1 "$$port.syn")" --object 1 </dev/null >"$$file.body" 2>"$$file.error" || status=$$?
	    if test "$$port" = 41812 && test "$$interrupted" = 1; then
	        test "$$status" = 9
	        test ! -s "$$file.body"
	    else
	        test "$$status" = 0
	        cmp "site/$$file" "$$file.body"
	    fi
	done
	if test "$$MODE" = allowed || test -s site/feed.sse; then
	    if test "$$interrupted" = 0; then test ! -s reset.tsv; fi
	    fields 'tcp.srcport == 41811 && tcp.flags.fin == 1' frame.number >slow-fin.tsv
	    fields 'tcp.srcport == 41811 && tcp.window_size_value > 0' frame.number >open.tsv
	    test -s zero.tsv
	    awk -v fast="$$(head -1 fast-stop.tsv)" -v zero="$$(head -1 zero.tsv)" -v slow="$$(head -1 slow-fin.tsv)" '$$1 > fast && $$1 > zero && $$1 < slow { resumed=1 } END { exit !resumed }' open.tsv
	elif test "$$MODE" = disconnected; then
	    test ! -s reset.tsv
	else
	    test "$$verified" -lt "$$(line 'Network interrupted one stream with reset')"
	    printf '41811\n' | cmp - reset.tsv
	    fields 'tcp.srcport == 41811 && tcp.flags.reset == 1 && tcp.flags.ack == 1 && tcp.len == 0' frame.number >reset-frame.tsv
	    test "$$(head -1 fast-stop.tsv)" -lt "$$(head -1 reset-frame.tsv)"
	    fields 'tcp.srcport == 41811 && tcp.flags.reset == 1' tcp.seq >reset-sequence.tsv
	    fields 'tcp.srcport == 41811 && tcp.flags.reset == 1' tcp.ack >reset-ack.tsv
	    printf '69\n' | cmp - reset-sequence.tsv
	    printf '4321\n' | cmp - reset-ack.tsv
	fi

# Offline evidence only. Run at the Network root after make inspect.
.PHONY: replay
replay:
	@inspect=build/inspect/inspect
	object() {
	    local status=0
	    timeout 10 "$$inspect" "$$capture" --follow "$$1" --object 1 </dev/null >"$$prefix-$$2.body" 2>"$$prefix-$$2.log" || status=$$?
	    test "$$status" = "$$3"
	    if test "$$status" != 0; then test ! -s "$$prefix-$$2.body"; fi
	}
	ipv4() {
	    timeout 10 "$$inspect" "$$capture" --tsv dhcp.message_type --where dhcp </dev/null >"$$prefix.dhcp"
	    printf '1\n2\n3\n5\n' | cmp - <(tail -n +2 "$$prefix.dhcp" | cut -f2)
	    timeout 10 "$$inspect" "$$capture" --tsv dns.id,dns.answer.a --where dns </dev/null >"$$prefix.dns"
	    if test "$$mode" = tap-pressure; then expected=3; else expected=2; fi
	    awk -v records="$$expected" 'NR == 2 {id=$$2} NR > 1 && $$2 != id {bad=1} $$3 == 167772674 {responses++} END {exit bad || NR!=records+1 || responses!=1 || $$3!=167772674}' "$$prefix.dns"
	    timeout 10 "$$inspect" "$$capture" --tsv arp.operation,arp.sender_ip,arp.target_ip --where arp </dev/null >"$$prefix.arp"
	    awk -v slow="$$slow" -v stop="$$stopped" '
	        $$2==1 && $$3==0 && $$4==167772687 {probes++}
	        $$2==1 && $$3==167772674 && $$4==167772687 {request=$$1}
	        $$2==2 && $$3==167772687 && $$4==167772674 && request>slow && $$1>request && $$1<stop {refreshed=1}
	        END {exit probes!=3 || !refreshed}' "$$prefix.arp"
	}
	# Network TSV prints MACs and the 64-bit IPv6 halves as decimal.
	ipv6() {
	    timeout 10 "$$inspect" "$$capture" --tsv icmp.type,eth.src,ndp.target.high,ndp.target.low --where ndp </dev/null >"$$prefix.ndp"
	    awk -F '\t' -v slow="$$slow" -v stop="$$stopped" -v mode="$$mode" '
	        BEGIN {guest=90520731923542; peer=90525193470466}
	        $$2==133 && $$3==guest {solicit=$$1}
	        $$2==134 && $$3==peer && solicit>0 {advertised=$$1}
	        $$4=="2306139568115613696" && $$5==21 {
	            if ($$2==135 && $$3==guest && advertised>0) probe=$$1
	            if ($$2==136 && $$3==peer && probe>0 && $$1>probe) duplicate=1
	            if ($$2==135 && $$3==peer && $$1>slow) request=$$1
	            if ($$2==136 && $$3==guest && request>slow && $$1>request && $$1<stop) refreshed=1
	        }
	        END {exit !probe || (mode=="tap6-conflict" ? !duplicate : duplicate || (slow>0 && !refreshed))}' "$$prefix.ndp"
	    timeout 10 "$$inspect" "$$capture" --tsv dns.id,dns.answer.aaaa.high,dns.answer.aaaa.low --where dns </dev/null >"$$prefix.dns"
	    if test "$$mode" = tap6-conflict; then
	        test "$$(wc -l <"$$prefix.dns")" = 1
	        return
	    fi
	    records=2
	    answer=2
	    if test "$$mode" = tap6-pressure; then records=3; fi
	    if test "$$mode" = tap6-refused; then answer=9; fi
	    awk -v records="$$records" -v answer="$$answer" '
	        NR == 2 {id=$$2}
	        NR > 1 && $$2 != id {bad=1}
	        $$3=="2306139568115613696" && $$4==answer {responses++}
	        END {exit bad || NR!=records+1 || responses!=1 || $$4!=answer}' "$$prefix.dns"
	}
	for mode in allowed cancelled disconnected stream pressure ambiguous tap-stream tap-pressure tap6-stream tap6-pressure tap6-conflict tap6-refused; do
	    capture="examples/sharing/$$mode.pcap"
	    prefix="build/sharing-$$mode"
	    timeout 10 "$$inspect" "$$capture" --tsv tcp.src_port --where 'tcp.flags.syn == 1 && tcp.dst_port == 18181' </dev/null >"$$prefix.syn"
	    case "$$mode" in
	        tap6-conflict|tap6-refused)
	            timeout 10 "$$inspect" "$$capture" --tsv tcp.src_port --where tcp </dev/null >"$$prefix.tcp"
	            test "$$(wc -l <"$$prefix.tcp")" = 1
	            slow=0
	            stopped=0
	            ipv6
	            continue;;
	    esac
	    test "$$(wc -l <"$$prefix.syn")" = 3
	    slow=$$(awk '$$2 == 41811 {print $$1}' "$$prefix.syn")
	    fast=$$(awk '$$2 == 41812 {print $$1}' "$$prefix.syn")
	    timeout 10 "$$inspect" "$$capture" --follow "$$slow" --sequence </dev/null >"$$prefix.jsonl"
	    zero=$$(sed -nE 's/.*"packet":([0-9]+),"from":"a".*"effective_window":0,.*"zero_window":true,.*/\1/p' "$$prefix.jsonl" | head -1)
	    timeout 10 "$$inspect" "$$capture" --tsv tcp.src_port --where 'tcp.flags.reset == 1' </dev/null >"$$prefix.rst"
	    case "$$mode" in
	        pressure|ambiguous|tap-pressure|tap6-pressure)
	            object "$$fast" fast 9
	            test "$$(wc -l <"$$prefix.rst")" = 2
	            stopped=$$(awk '$$2 == 41812 {print $$1}' "$$prefix.rst");;
	        *)
	            object "$$fast" fast 0
	            if test "$$mode" = stream || test "$$mode" = tap-stream || test "$$mode" = tap6-stream; then
	                {
	                    printf 'id: first\nevent: progress\ndata: started\n\n:'
	                    printf 'pulse%.0s' {1..29}
	                    printf '\nid: second\ndata: left\ndata: right\n\n'
	                } | cmp - "$$prefix-fast.body"
	            else printf pong | cmp - "$$prefix-fast.body"
	            fi
	            timeout 10 "$$inspect" "$$capture" --tsv tcp.src_port --where 'tcp.src_port == 41812 && tcp.flags.fin == 1' </dev/null >"$$prefix.fin"
	            stopped=$$(awk 'NR == 2 {print $$1}' "$$prefix.fin")
	            if test "$$mode" = cancelled; then
	                test "$$(wc -l <"$$prefix.rst")" = 2
	                test "$$stopped" -lt "$$(awk '$$2 == 41811 {print $$1}' "$$prefix.rst")"
	            else test "$$(wc -l <"$$prefix.rst")" = 1
	            fi;;
	    esac
	    case "$$mode" in
	        tap-*|tap6-*)
	            case "$$mode" in tap6-*) ipv6;; *) ipv4;; esac
	            timeout 10 "$$inspect" "$$capture" --tsv tcp.window --where 'tcp.src_port == 41811' </dev/null >"$$prefix.window"
	            awk -v stop="$$stopped" 'NR>1 && $$2<536 && $$1<stop {small=1} END {exit !small}' "$$prefix.window";;
	        *) test "$$zero" -lt "$$stopped";;
	    esac
	    if test "$$mode" = cancelled || test "$$mode" = disconnected; then
	        object "$$slow" slow 9
	        if grep -Fq '"window_update":true' "$$prefix.jsonl"; then exit 1; fi
	    else
	        object "$$slow" slow 0
	        printf 's%.0s' {1..8192} | cmp - "$$prefix-slow.body"
	        opened=$$(sed -nE 's/.*"packet":([0-9]+),"from":"a".*"effective_window":[1-9][0-9]*,.*"window_update":true,.*/\1/p' "$$prefix.jsonl" | head -1)
	        test "$$zero" -lt "$$opened"
	        test "$$stopped" -lt "$$opened"
	    fi
	done
