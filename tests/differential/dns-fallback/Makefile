# Offline guest TCP fallback evidence, scoped by capture and interface.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
INSPECT ?= build/inspect/inspect
TSHARK ?= tshark
EDITCAP ?= editcap
D ?= build/differential
define compare_dns
	compare() {
	    timeout 10 $(TSHARK) -n -2 -r "$$dir/$$sample" -Y 'dns' -T fields -e frame.number -e frame.time_epoch \
	        -e dns.response_to -e dns.flags.truncated -e dns.count.answers -e tcp.stream -e tcp.segment |
	      awk -F '\t' 'BEGIN {OFS="\t"} {
	        split($$2,time,".")
	        if(!epoch)epoch=time[1]
	        stamp[$$1]=(time[1]-epoch)*1000000+substr(time[2]"000000",1,6)
	        if($$4=="True" && $$6=="") { request=$$3; truncated=$$1 }
	        if($$6!="" && $$3!="") {
	          split($$7,frames,",")
	          print request,truncated,$$6,$$3,($$7=="" ? $$1 : frames[1]),$$1,$$5,($$4=="True" ? "tcp_truncated" : "answered"),stamp[truncated]-stamp[request],stamp[$$3]-stamp[truncated],stamp[$$1]-stamp[$$3],stamp[$$1]-stamp[request]
	        }
	      }' >"$$dir/expected"
	    test $$(wc -l <"$$dir/expected") = 1
	    jq -r 'select(.kind=="dns_fallback") |
	      [.["udp.request"],.packet,.["tcp.stream"],.["tcp.query"],.["tcp.response_start"],.["tcp.response"],.["tcp.answers"],.status,.["udp.time_ticks"],.retry_ticks,.["tcp.time_ticks"],.elapsed_ticks] | @tsv' \
	        "$$dir/$$sample.json" | diff -u "$$dir/expected" -
	}
endef

.PHONY: check
check: guests
	$(compare_dns)
	dir=$(D)/dns-fallback
	mkdir -p "$$dir"
	ulimit -s 4096
	for sample in resources alternate oversize silence truncated retry; do
	    gzip -dc tests/differential/dns-fallback/$$sample.pcap.gz >"$$dir/$$sample"
	    timeout 10 $(INSPECT) "$$dir/$$sample" --dns --fallback >"$$dir/$$sample.json"
	    jq -es '.[-1].kind=="dns_fallback_summary" and .[-1].selected>0' "$$dir/$$sample.json"
	done
	for sample in resources alternate truncated; do
	    compare
	done
	jq -es '.[0].status=="no_reply" and .[0]["tcp.response_state"]=="partial" and .[0]["tcp.query"]==6 and (.[0]|has("elapsed")|not)' "$$dir/oversize.json"
	jq -es '.[0].status=="no_reply" and .[0]["tcp.response_state"]=="open" and .[0]["tcp.query"]==6' "$$dir/silence.json"
	jq -es 'any(.packet==2 and .status=="invalid_udp" and .["udp.id"]==459 and (has("qtype")|not)) and any(.packet==5 and .status=="ambiguous_udp") and all(.[];has("tcp.query")|not)' "$$dir/retry.json"
	src="$$dir/resources"
	timeout 10 $(INSPECT) /dev/stdin --dns --fallback --where 'dns.qname=omega.invalid && dns.flags.truncated=true' <"$$src" | cmp - "$$dir/resources.json"
	timeout 10 $(INSPECT) "$$src" --dns --fallback --where 'frame.number=6' | jq -es 'length==1 and .[0].truncated==1 and .[0].selected==0'
	timeout 10 $(INSPECT) examples/resources/resources-4.pcap --dns --fallback | jq -es 'length==1 and .[0].truncated==0'
	# A TCP retry may choose a fresh DNS transaction identifier.
	cp "$$src" "$$dir/changed-id"
	for offset in 500 673; do printf '\022\064' |dd of="$$dir/changed-id" bs=1 seek=$$offset conv=notrunc status=none; done
	timeout 10 $(TSHARK) -n -2 -r "$$dir/changed-id" -Y 'tcp && dns' -T fields -e dns.id | cmp - <(printf '0x1234\n0x1234\n')
	timeout 10 $(INSPECT) "$$dir/changed-id" --dns --fallback | jq -es '.[0]["tcp.id"]==4660 and .[0]["udp.id"]==459 and .[0].status=="answered"'
	# Two identical client/resolver pairs on separate capture sections are unrelated.
	timeout 10 $(EDITCAP) -F pcap -r "$$src" "$$dir/udp" 1-2
	timeout 10 $(EDITCAP) -F pcap -r "$$src" "$$dir/tcp" 3-12
	for part in udp tcp; do timeout 10 $(EDITCAP) -F pcapng "$$dir/$$part" "$$dir/$$part.ng"; done
	cat "$$dir/udp.ng" "$$dir/tcp.ng" >"$$dir/separate"
	timeout 10 $(INSPECT) "$$dir/separate" --dns --fallback | jq -es '.[0].status=="no_retry" and (.[0]|has("tcp.stream")|not)'
	# Keep both candidates even when the display predicate hides the first.
	timeout 10 $(EDITCAP) -F pcap -t 0.100 "$$dir/udp" "$$dir/later"
	{ cat "$$dir/udp"; tail -c+25 "$$dir/later"; tail -c+25 "$$dir/tcp"; } >"$$dir/two"
	timeout 10 $(INSPECT) "$$dir/two" --dns --fallback --where 'frame.number=4' | jq -es '.[0].status=="ambiguous_retry" and .[-1].truncated==2 and .[-1].selected==1'
	# The history is bounded independently of display selection.
	{ cat "$$dir/udp"; for copy in {1..256}; do tail -c+25 "$$dir/udp"; done; } >"$$dir/full"
	status=0
	timeout 10 $(INSPECT) "$$dir/full" --dns --fallback --where 'frame.number=2' >"$$dir/rejected" 2>/dev/null || status=$$?
	test "$$status" = 4
	test ! -s "$$dir/rejected"
	status=0
	timeout 10 $(INSPECT) "$$src" --dns --fallback --where 'dns.tcp.number=1' >"$$dir/rejected" 2>/dev/null || status=$$?
	test "$$status" = 2
	test ! -s "$$dir/rejected"
	export_chain() {
	    timeout 10 $(INSPECT) "$$1" --dns --fallback --capture-exchanges --where "$$2" >"$$dir/export"
	}
	reject_chain() {
	    status=0
	    timeout 10 $(INSPECT) "$$2" --dns --fallback --capture-exchanges --where "$$3" >"$$dir/rejected" 2>/dev/null || status=$$?
	    test "$$status" = "$$1"
	    test ! -s "$$dir/rejected"
	}
	for input in resources alternate changed-id truncated; do
	    export_chain "$$dir/$$input" 'dns.qname=omega.invalid && frame.number=2'
	    frames=8
	    if test "$$input" = truncated; then frames=8-9; fi
	    timeout 10 $(EDITCAP) -F pcap -r "$$dir/$$input" "$$dir/expected" 1-2 6 "$$frames"
	    cmp "$$dir/expected" "$$dir/export"
	    timeout 10 $(TSHARK) -n -2 -r "$$dir/export" -Y 'dns' -T fields -e dns.flags.truncated >"$$dir/flags"
	    final=False
	    if test "$$input" = truncated; then final=True; fi
	    printf 'False\nTrue\nFalse\n%s\n' "$$final" | cmp - "$$dir/flags"
	done
	# A predicate on the TCP response cannot select a chain.
	export_chain "$$src" 'frame.number=8'
	head -c24 "$$src" | cmp - "$$dir/export"
	for input in silence oversize retry separate two; do reject_chain 19 "$$dir/$$input" 'dns.flags.truncated'; done
	reject_chain 19 "$$dir/two" 'frame.number=4'
	reject_chain 4 "$$dir/full" 'frame.number=2'
	reject_chain 2 "$$src" 'dns.tcp.number=1'
	# A readable question can still be a truncated UDP datagram. Add one
	# declared byte to the first record, IPv4 packet and UDP datagram,
	# without changing the available bytes or repairing checksums.
	cp "$$src" "$$dir/missing"
	printf '\112' | dd of="$$dir/missing" bs=1 seek=36 conv=notrunc status=none
	printf '\074' | dd of="$$dir/missing" bs=1 seek=57 conv=notrunc status=none
	printf '\050' | dd of="$$dir/missing" bs=1 seek=79 conv=notrunc status=none
	timeout 10 $(INSPECT) "$$dir/missing" --dns --fallback | jq -es '.[0].status=="answered"'
	reject_chain 19 "$$dir/missing" 'frame.number=2'
	# A pipe cannot be verified for replay.
	status=0
	cat "$$src" | timeout 10 $(INSPECT) /dev/stdin --dns --fallback --capture-exchanges >"$$dir/rejected" 2>/dev/null || status=$$?
	test "$$status" = 3
	test ! -s "$$dir/rejected"
	# Two identical sections remain independently addressable. The first
	# has no selected packets but retains its section and interface.
	timeout 10 $(EDITCAP) -F pcapng "$$src" "$$dir/source.ng"
	cat "$$dir/source.ng" "$$dir/source.ng" >"$$dir/repeated.ng"
	export_chain "$$dir/repeated.ng" 'frame.number=14'
	timeout 10 $(TSHARK) -n -r "$$dir/export" -T fields -e frame.section_number -e frame.interface_id -e frame.len |
	  cmp - <(printf '2\t0\t73\n2\t0\t73\n2\t0\t87\n2\t0\t103\n')
	timeout 10 $(INSPECT) "$$dir/export" --metadata | jq -es '[.[] | select(.kind=="interface") | [.section,.interface]]==[[0,0],[1,0]]'
	# An unresolved selected TC in another section refuses the entire set.
	timeout 10 $(EDITCAP) -F pcapng "$$dir/silence" "$$dir/silence.ng"
	cat "$$dir/source.ng" "$$dir/silence.ng" >"$$dir/unresolved.ng"
	reject_chain 19 "$$dir/unresolved.ng" 'dns.flags.truncated'
	export_chain "$$dir/unresolved.ng" 'frame.number=2'
	timeout 10 $(TSHARK) -n -r "$$dir/export" -T fields -e frame.number | cmp - <(seq 4)

# Recordings built in the isolated dual-stack guest DNS lab.
GUESTS ?= examples/resources/dns
.PHONY: guests
guests:
	$(compare_dns)
	dir=$(D)/dns-fallback/guests
	mkdir -p "$$dir"
	ulimit -s 4096
	for family in 4 6; do
	    record_type=1
	    if test "$$family" = 6; then record_type=28; fi
	    for name in resources alternate truncated oversize silence encoded; do
	        sample=$$name-$$family
	        gzip -dc "$(GUESTS)/$$sample.pcap.gz" >"$$dir/$$sample"
	        timeout 10 $(INSPECT) "$$dir/$$sample" --dns --fallback >"$$dir/$$sample.json"
	        if test "$$name" != encoded; then
	            jq -es --argjson rr "$$record_type" 'length==2 and .[0].qtype==$$rr and .[-1].selected==1 and .[-1].truncated==1' "$$dir/$$sample.json"
	        fi
	    done
	    jq -es 'length==1 and .[0].truncated==0' "$$dir/encoded-$$family.json"
	    jq -es '.[0].status=="no_reply" and .[0]["tcp.response_state"]=="partial" and (.[0]|has("elapsed")|not)' "$$dir/oversize-$$family.json"
	    jq -es '.[0].status=="no_reply" and .[0]["tcp.response_state"]=="open"' "$$dir/silence-$$family.json"
	    for name in resources alternate truncated; do
	        sample=$$name-$$family
	        compare
	    done
	done
