SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
.PHONY: prepare verify

prepare:
	@mkdir site
	printf 'pong' >site/fast
	case "$$MODE" in
	    allowed|refused) printf s;;
	    cancelled) printf c;;
	    expired) printf t;;
	    stale) printf x;;
	    disconnected) printf d;;
	    *) exit 1;;
	esac >site/slow
	printf 's%.0s' {1..8191} >>site/slow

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
	verified=$$(line 'Network quick response verified')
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
	    allowed)
	        test "$$verified" -lt "$$(line 'Network reader resumed')"
	        check 'Cathedral network: verified'
	        check 'Cathedral kernel: initial program stopped: Returned(0)';;
	    cancelled) check 'Cathedral kernel: initial program stopped: Returned(18)';;
	    expired) check 'Cathedral kernel: initial program stopped: Returned(19)';;
	    stale) check 'Cathedral kernel: initial program stopped: Returned(20)';;
	    disconnected) check 'Cathedral kernel: initial program stopped: Returned(23)';;
	    *) exit 1;;
	esac
	test "$$(wc -l <access.log)" = 2
	grep -Fxq 'GET /fast HTTP/1.1|omega.invalid:18181|200|4' access.log
	grep -Fxq 'GET /slow HTTP/1.1|omega.invalid:18181|200|8192' access.log
	capture="../$$MODE.pcap"
	fields() {
	    timeout 10 tshark -r "$$capture" -o ip.check_checksum:TRUE -o udp.check_checksum:TRUE -o tcp.check_checksum:TRUE -Y "$$1" -Tfields -e "$$2" </dev/null
	}
	fields '(ip && !(ip.checksum.status == 1)) || (tcp && !(tcp.checksum.status == 1)) || (udp && !(udp.checksum.status == 1))' frame.number >invalid.tsv
	test ! -s invalid.tsv
	fields 'tcp.flags.syn == 1 && tcp.flags.ack == 0' tcp.srcport | sort -u >sources.tsv
	printf '41811\n41812\n' | cmp - sources.tsv
	fields 'tcp.srcport == 41811 && tcp.window_size_value == 0 && tcp.flags.reset == 0' frame.number >zero.tsv
	fields 'tcp.srcport == 41812 && tcp.flags.fin == 1' frame.number >fast-fin.tsv
	test "$$(head -1 zero.tsv)" -lt "$$(head -1 fast-fin.tsv)"
	fields 'tcp.flags.reset == 1' tcp.srcport >reset.tsv
	for port in 41811 41812; do
	    if test "$$port" = 41811; then
	        if test "$$MODE" != allowed; then continue; fi
	        file=slow
	    else file=fast
	    fi
	    fields "tcp.srcport == $$port && tcp.flags.syn == 1" frame.number >"$$port.syn"
	    timeout 10 "$$NETWORK/build/inspect/inspect" "$$capture" --follow "$$(head -1 "$$port.syn")" --object 1 </dev/null >"$$file.body"
	    cmp "site/$$file" "$$file.body"
	done
	if test "$$MODE" = allowed; then
	    test ! -s reset.tsv
	    fields 'tcp.srcport == 41811 && tcp.flags.fin == 1' frame.number >slow-fin.tsv
	    fields 'tcp.srcport == 41811 && tcp.window_size_value > 0' frame.number >open.tsv
	    awk -v fast="$$(head -1 fast-fin.tsv)" -v slow="$$(head -1 slow-fin.tsv)" '$$1 > fast && $$1 < slow { resumed=1 } END { exit !resumed }' open.tsv
	elif test "$$MODE" = disconnected; then
	    test ! -s reset.tsv
	else
	    test "$$verified" -lt "$$(line 'Network interrupted one stream with reset')"
	    printf '41811\n' | cmp - reset.tsv
	    fields 'tcp.srcport == 41811 && tcp.flags.reset == 1 && tcp.flags.ack == 1 && tcp.len == 0' frame.number >reset-frame.tsv
	    test "$$(head -1 fast-fin.tsv)" -lt "$$(head -1 reset-frame.tsv)"
	    fields 'tcp.srcport == 41811 && tcp.flags.reset == 1' tcp.seq >reset-sequence.tsv
	    fields 'tcp.srcport == 41811 && tcp.flags.reset == 1' tcp.ack >reset-ack.tsv
	    printf '69\n' | cmp - reset-sequence.tsv
	    printf '4321\n' | cmp - reset-ack.tsv
	fi

# Offline evidence only. Run at the Network root after make inspect.
.PHONY: replay
replay:
	@inspect=build/inspect/inspect
	for mode in allowed cancelled disconnected; do
	    capture="examples/sharing/$$mode.pcap"
	    prefix="build/sharing-$$mode"
	    timeout 10 "$$inspect" "$$capture" --tsv tcp.src_port --where 'tcp.flags.syn == 1 && tcp.dst_port == 18181' </dev/null >"$$prefix.syn"
	    test "$$(wc -l <"$$prefix.syn")" = 3
	    slow=$$(awk '$$2 == 41811 {print $$1}' "$$prefix.syn")
	    fast=$$(awk '$$2 == 41812 {print $$1}' "$$prefix.syn")
	    timeout 10 "$$inspect" "$$capture" --follow "$$fast" --object 1 </dev/null >"$$prefix-fast.body"
	    printf pong | cmp - "$$prefix-fast.body"
	    timeout 10 "$$inspect" "$$capture" --follow "$$slow" --sequence </dev/null >"$$prefix.jsonl"
	    zero=$$(sed -nE 's/.*"packet":([0-9]+),"from":"a".*"effective_window":0,.*"zero_window":true,.*/\1/p' "$$prefix.jsonl" | head -1)
	    timeout 10 "$$inspect" "$$capture" --tsv tcp.src_port --where 'tcp.src_port == 41812 && tcp.flags.fin == 1' </dev/null >"$$prefix.fin"
	    fin=$$(awk 'NR == 2 {print $$1}' "$$prefix.fin")
	    test "$$zero" -lt "$$fin"
	    timeout 10 "$$inspect" "$$capture" --tsv tcp.src_port --where 'tcp.flags.reset == 1' </dev/null >"$$prefix.rst"
	    if test "$$mode" = allowed; then
	        timeout 10 "$$inspect" "$$capture" --follow "$$slow" --object 1 </dev/null >"$$prefix-slow.body"
	        printf 's%.0s' {1..8192} | cmp - "$$prefix-slow.body"
	        opened=$$(sed -nE 's/.*"packet":([0-9]+),"from":"a".*"effective_window":[1-9][0-9]*,.*"window_update":true,.*/\1/p' "$$prefix.jsonl" | head -1)
	        test "$$fin" -lt "$$opened"
	    else
	        status=0
	        timeout 10 "$$inspect" "$$capture" --follow "$$slow" --object 1 </dev/null >"$$prefix-slow.body" 2>"$$prefix.log" || status=$$?
	        test "$$status" = 9
	        test ! -s "$$prefix-slow.body"
	        if grep -Fq '"window_update":true' "$$prefix.jsonl"; then exit 1; fi
	    fi
	    if test "$$mode" = cancelled; then
	        test "$$(wc -l <"$$prefix.rst")" = 2
	        test "$$fin" -lt "$$(awk '$$2 == 41811 {print $$1}' "$$prefix.rst")"
	    else
	        test "$$(wc -l <"$$prefix.rst")" = 1
	    fi
	done
