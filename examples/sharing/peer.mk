SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
.PHONY: prepare verify

prepare:
	@mkdir site
	printf 'pong' >site/fast
	case "$$MODE" in
	    allowed|refused|stream|pressure|ambiguous) printf s;;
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
	test "$$(grep -Fc 'query[A] omega.invalid' "../$$MODE-dns.log")" = 1
	if test "$$MODE" = refused; then
	    check 'Network DNS destination refused'
	    check 'Cathedral kernel: initial program stopped: Returned(12)'
	    if check 'Network reader has no device'; then exit 1; fi
	    test ! -s access.log
	    exit 0
	fi
	check 'Network DNS A answer matched'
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
	capture="../$$MODE.pcap"
	fields() {
	    timeout 10 tshark -r "$$capture" -o ip.check_checksum:TRUE -o udp.check_checksum:TRUE -o tcp.check_checksum:TRUE -Y "$$1" -Tfields -e "$$2" </dev/null
	}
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
	test "$$(head -1 zero.tsv)" -lt "$$(head -1 fast-stop.tsv)"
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
	    awk -v fast="$$(head -1 fast-stop.tsv)" -v slow="$$(head -1 slow-fin.tsv)" '$$1 > fast && $$1 < slow { resumed=1 } END { exit !resumed }' open.tsv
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
	for mode in allowed cancelled disconnected stream pressure ambiguous; do
	    capture="examples/sharing/$$mode.pcap"
	    prefix="build/sharing-$$mode"
	    timeout 10 "$$inspect" "$$capture" --tsv tcp.src_port --where 'tcp.flags.syn == 1 && tcp.dst_port == 18181' </dev/null >"$$prefix.syn"
	    test "$$(wc -l <"$$prefix.syn")" = 3
	    slow=$$(awk '$$2 == 41811 {print $$1}' "$$prefix.syn")
	    fast=$$(awk '$$2 == 41812 {print $$1}' "$$prefix.syn")
	    timeout 10 "$$inspect" "$$capture" --follow "$$slow" --sequence </dev/null >"$$prefix.jsonl"
	    zero=$$(sed -nE 's/.*"packet":([0-9]+),"from":"a".*"effective_window":0,.*"zero_window":true,.*/\1/p' "$$prefix.jsonl" | head -1)
	    timeout 10 "$$inspect" "$$capture" --tsv tcp.src_port --where 'tcp.flags.reset == 1' </dev/null >"$$prefix.rst"
	    case "$$mode" in
	        pressure|ambiguous)
	            object "$$fast" fast 9
	            test "$$(wc -l <"$$prefix.rst")" = 2
	            stopped=$$(awk '$$2 == 41812 {print $$1}' "$$prefix.rst");;
	        *)
	            object "$$fast" fast 0
	            if test "$$mode" = stream; then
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
	    test "$$zero" -lt "$$stopped"
	    if test "$$mode" = cancelled || test "$$mode" = disconnected; then
	        object "$$slow" slow 9
	        if grep -Fq '"window_update":true' "$$prefix.jsonl"; then exit 1; fi
	    else
	        object "$$slow" slow 0
	        printf 's%.0s' {1..8192} | cmp - "$$prefix-slow.body"
	        opened=$$(sed -nE 's/.*"packet":([0-9]+),"from":"a".*"effective_window":[1-9][0-9]*,.*"window_update":true,.*/\1/p' "$$prefix.jsonl" | head -1)
	        test "$$stopped" -lt "$$opened"
	    fi
	done
