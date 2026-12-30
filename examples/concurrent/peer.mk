SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
.PHONY: prepare verify

prepare:
	@mkdir site
	printf 'pong' >site/fast
	printf 's%.0s' {1..2047} >site/slow
	if test "$$MODE" = altered; then printf x >>site/slow; else printf s >>site/slow; fi
	if test "$$MODE" = stalled; then : >site/stall; fi

verify:
	@log="../$$MODE.log"
	check() { grep -aFq "$$1" "$$log"; }
	test "$$(grep -Fc 'query[A] omega.invalid' "../$$MODE-dns.log")" = 1
	if test "$$MODE" = refused; then
	    check 'Network DNS destination refused'
	    check 'Cathedral kernel: initial program stopped: Returned(12)'
	    test ! -s access.log
	    test "$$(grep -ac 'Network closed flow denied' "$$log")" = 1
	    exit 0
	fi
	check 'Network DNS A answer matched'
	test "$$(grep -ac 'Network TCP recovered omitted GET' "$$log")" = 2
	test "$$(grep -ac 'Network closed flow denied' "$$log")" = 2
	check 'Network stale page dropped'
	check 'Network accounting resumed after busy channel'
	check 'Network socket accounts and broker grants released'
	check 'Network fast response verified first'
	first=$$(grep -anF 'Network fast response verified first' "$$log" | cut -d: -f1)
	released=$$(grep -anF 'Network socket accounts and broker grants released' "$$log" | cut -d: -f1)
	test "$$first" -lt "$$released"
	case "$$MODE" in
	    allowed|dropped)
	        check 'Network both responses verified'
	        check 'Cathedral kernel: initial program stopped: Returned(0)'
	        check 'Cathedral network: verified'
	        if test "$$MODE" = dropped; then test "$$(awk '$$3 == "DROP" {print $$1}' ../dropped-drops.log)" = 1; fi;;
	    altered)
	        check 'Network slow response refused'
	        check 'Cathedral kernel: initial program stopped: Returned(14)';;
	    stalled)
	        check 'Network slow socket cancelled at deadline'
	        test "$$first" -lt "$$(grep -anF 'Network slow socket cancelled at deadline' "$$log" | cut -d: -f1)"
	        check 'Network slow response discarded'
	        check 'Cathedral kernel: initial program stopped: Returned(16)';;
	    *) exit 1;;
	esac
	grep -Fxq 'GET /fast HTTP/1.1|omega.invalid:18181|200|4' access.log
	if test "$$MODE" != stalled; then grep -Fxq 'GET /slow HTTP/1.1|omega.invalid:18181|200|2048' access.log; fi
	capture="../$$MODE.pcap"
	fields() {
	    timeout 10 tshark -r "$$capture" -o ip.check_checksum:TRUE -o udp.check_checksum:TRUE -o tcp.check_checksum:TRUE -Y "$$1" -Tfields -e "$$2" </dev/null
	}
	fields '(ip && !(ip.checksum.status == 1)) || (tcp && !(tcp.checksum.status == 1)) || (udp && !(udp.checksum.status == 1))' frame.number >invalid.tsv
	test ! -s invalid.tsv
	fields 'tcp.flags.syn == 1 && tcp.flags.ack == 0' tcp.srcport | sort -u >sources.tsv
	printf '41711\n41712\n' | cmp - sources.tsv
	for port in 41711 41712; do
	    fields "tcp.srcport == $$port && tcp.flags.syn == 1" frame.number >"$$port.syn"
	    fields "tcp.dstport == $$port && tcp.flags.fin == 1" frame.number >"$$port.fin"
	    if test "$$port" = 41711; then
	        if test "$$MODE" = stalled; then test ! -s 41711.fin; continue; fi
	        file=slow
	    else file=fast
	    fi
	    timeout 10 "$$NETWORK/build/inspect/inspect" "$$capture" --follow "$$(head -1 "$$port.syn")" --object 1 </dev/null >"$$file.body"
	    cmp "site/$$file" "$$file.body"
	done
	test "$$(head -1 41711.syn)" -lt "$$(head -1 41712.fin)"
	if test "$$MODE" != stalled; then test "$$(head -1 41712.fin)" -lt "$$(head -1 41711.fin)"; fi

# Invoked at Network's root. This check has no host peer dependencies.
.PHONY: replay
replay:
	@inspect=build/inspect/inspect
	for mode in allowed stalled; do
	    capture="examples/concurrent/$$mode.pcap"
	    prefix="build/concurrent-$$mode"
	    timeout 10 "$$inspect" "$$capture" --tsv tcp.src_port --where 'tcp.flags.syn == 1 && tcp.dst_port == 18181' </dev/null >"$$prefix.tsv"
	    test "$$(wc -l <"$$prefix.tsv")" = 3
	    fast=$$(awk '$$2 == 41712 {print $$1}' "$$prefix.tsv")
	    slow=$$(awk '$$2 == 41711 {print $$1}' "$$prefix.tsv")
	    test "$$slow" -lt "$$fast"
	    timeout 10 "$$inspect" "$$capture" --follow "$$fast" --object 1 </dev/null >"$$prefix-fast.body"
	    printf pong | cmp - "$$prefix-fast.body"
	    if test "$$mode" = allowed; then
	        timeout 10 "$$inspect" "$$capture" --follow "$$slow" --object 1 </dev/null >"$$prefix-slow.body"
	        printf 's%.0s' {1..2048} | cmp - "$$prefix-slow.body"
	    else
	        timeout 10 "$$inspect" "$$capture" --follow "$$slow" --http </dev/null >"$$prefix-slow.jsonl"
	        grep -Eq '"kind":"application_end",.*"from":"b","available":[1-9][0-9]*,"consumed":0,"boundary":"open","status":"incomplete"' "$$prefix-slow.jsonl"
	        status=0
	        timeout 10 "$$inspect" "$$capture" --follow "$$slow" --object 1 </dev/null >"$$prefix-slow.body" 2>"$$prefix-slow.log" || status=$$?
	        test "$$status" = 9
	        test ! -s "$$prefix-slow.body"
	    fi
	done
