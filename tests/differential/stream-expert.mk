# Generated boundary cases plus independent OpenSSL, nghttpd and Unbound peers.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
INSPECT ?= build/inspect/inspect
TSHARK ?= tshark
D ?= build/differential
.PHONY: check
check:
	ulimit -s 4096
	dir=$(D)/stream-expert
	mkdir -p "$$dir"
	for sample in tls-controls dns-peer http2-timing; do
		gzip -dc "tests/differential/$$sample.pcap.gz" >"$$dir/$$sample"
	done
	for protocol in dns tls; do
		LC_ALL=C awk -v protocol="$$protocol" -f tests/differential/stream-records.awk \
			-f tests/differential/stream-expert.awk >"$$dir/$$protocol"
	done
	inspect=(timeout 10 $(INSPECT))
	reader=(timeout 10 $(TSHARK) -n -2)
	"$${reader[@]}" -r "$$dir/tls-controls" -d tcp.port==18444,tls -Y tls.alert_message \
		-T fields -e frame.number -e tcp.stream -e tls.alert_message.level -e tls.alert_message.desc >"$$dir/alerts"
	"$${inspect[@]}" "$$dir/tls-controls" --decode tls 18444 --expert --tsv tcp.stream,tls.alert_message.level,stream.detail \
		--where 'stream.issue=19 && tls.alert_message.fatal=true' | tail -n+2 | cmp - "$$dir/alerts"
	"$${inspect[@]}" "$$dir/tls-controls" --decode tls 18444 --expert |
		jq -es 'length==4 and .[-1].findings==3 and .[-1].fatal_alerts==3 and .[-1].kind=="tls_expert_summary" and
			[.[:-1][]."stream.detail"]==[70,120,48] and (tostring|contains("fixture.test")|not)'
	# The TLS 1.2 encrypted closing alerts must remain opaque.
	"$${inspect[@]}" tools/inspect/fixtures/hello.pcap --decode tls 38443 --expert |
		jq -es 'length==1 and .[0].findings==0 and .[0].records>0'
	# Two failures in frame 4. The second cannot inherit the first
	# record's alert. Only one of the two partial senders sent FIN.
	"$${inspect[@]}" "$$dir/tls" --decode tls 38080 --expert |
		jq -es '[.[:-1][] | [.packet,."stream.start_in",."stream.issue"]]==[[4,3,19],[4,4,7],[8,7,10],[14,14,20],[17,17,21]] and
			.[0]."stream.terminal"==0 and .[1]."stream.terminal"==1 and (.[1]|has("tls.record.number")|not) and
			.[-1].partial==2 and .[-1].findings==5 and .[-1].selected==5'
	# A split wire message ends in the same packet as a malformed
	# length prefix. Only the first finding has DNS field evidence.
	"$${inspect[@]}" "$$dir/dns" --decode dns 38080 --expert --tsv stream.issue,stream.start_in,dns.id |
		tail -n+2 | cmp - <(printf '4\t25\t3\t45257\n4\t7\t4\t\n')
	"$${inspect[@]}" "$$dir/dns" --decode dns 38080 --expert --values stream.issue |
		jq -es '.[-2].rows==2 and .[-2].packets==1 and .[-1].selected==2 and .[-1].findings==2'
	"$${reader[@]}" -r "$$dir/dns-peer" -d tcp.port==30953,dns -Y 'dns.a==127.0.0.4' \
		-T fields -e frame.number -e tcp.stream -e dns.id |
		awk -F '\t' '{split($$3, ids, ","); for (answer in ids) if(ids[answer]=="0xb101") print $$1 "\t" $$2 "\t45313"}' >"$$dir/ambiguous"
	test "$$(wc -l <"$$dir/ambiguous")" = 2
	"$${inspect[@]}" "$$dir/dns-peer" --decode dns 30953 --expert --tsv tcp.stream,dns.id \
		--where 'dns.qname=c.fixture.test && dns.tcp.matches=2 && stream.issue=27' | tail -n+2 | cmp - "$$dir/ambiguous"
	"$${inspect[@]}" "$$dir/dns-peer" --decode dns 30953 --expert |
		jq -es 'length==3 and all(.[:-1][]; .issue=="dns_ambiguous" and (has("dns.response_to")|not)) and
			.[-1].matched==2 and .[-1].selected==2 and .[-1].findings==2 and (tostring|contains("fixture.test")|not)'
	"$${reader[@]}" -r "$$dir/http2-timing" -d tcp.port==38082,http2 -Y http2.rst_stream.error \
		-T fields -E occurrence=l -e frame.number -e http2.streamid -e http2.rst_stream.error >"$$dir/reset"
	"$${inspect[@]}" "$$dir/http2-timing" --decode http2 38082 --expert --tsv http2.streamid,stream.detail \
		--where 'http2.request_in=14 && stream.reset' | tail -n+2 | cmp - "$$dir/reset"
	"$${inspect[@]}" --filters |
		jq -es 'any(.[]; .name=="stream.issue" and .mode=="--expert" and ((.profiles|sort)==["dns","git","http","http2","resp","tls","web"]))'
	for command in '--decode tls 38080 --expert --tsv tls.handshake.extensions_server_name' \
		'--decode dns 38080 --expert --where tls.alert_message' '--decode tls 38080 --where stream.issue' \
		'--follow 1 --large --decode tls --expert' '--decode http2 38080 --expert --where web.exchange_id'; do
		status=0
		"$${inspect[@]}" "$$dir/tls" $$command >"$$dir/refused" 2>/dev/null || status=$$?
		test "$$status" = 2
		test ! -s "$$dir/refused"
	done
