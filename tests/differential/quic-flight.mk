# Clear QUIC headers only. Use TShark for UDP and clocks, without interpreting QUIC.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
INSPECT ?= build/inspect/inspect
TSHARK ?= tshark
EDITCAP ?= editcap
D ?= build/differential

.PHONY: check
check:
	dir=$(D)/quic-flight
	mkdir -p "$$dir"
	gzip -dc tests/differential/quic-flight.pcap.gz >"$$dir/doq"
	ulimit -s 4096
	columns=udp.stream,flow.first,quic.long.index,quic.long.offset,quic.long.version,quic.long.kind,quic.long.wire_length,quic.long.dcil,quic.long.scil,quic.long.client,quic.connection.number,quic.initial_in,quic.response_in,quic.handshake_in,quic.time_ticks,quic.handshake_time_ticks
	sample=tests/differential/quic.pcap
	for port in 443 18853 18854 18855; do
	    file="$$dir/doq"
	    if test "$$port" = 443; then file="$$sample"; fi
	    timeout 15 $(TSHARK) -n --disable-protocol quic -r "$$file" -T fields -e frame.number -e frame.time_epoch \
	      -e udp.stream -e udp.srcport -e udp.dstport -e udp.payload |
	      awk -v port="$$port" -f tests/differential/quic-flight.awk >"$$dir/$$port.ref"
	    timeout 10 $(INSPECT) "$$file" --decode quic "$$port" --tsv "$$columns" | tail -n+2 | diff -u "$$dir/$$port.ref" -
	    timeout 10 $(INSPECT) "$$file" --decode quic "$$port" >"$$dir/$$port.json"
	    jq -se 'all(.[]; (has("tcp.stream") or has("quic.long.dcid") or has("quic.long.scid") or has("quic.long.token")) | not) and
	      .[-1].kind=="quic_summary" and .[-1].long_headers==(length-1)' "$$dir/$$port.json" >/dev/null
	done
	summary() {
	    jq -se ".[-1] | .long_headers==$$2 and .connections==$$3 and .first_responses==$$4 and .server_handshakes==$$5 and .conflicts==$$6" "$$dir/$$1.json" >/dev/null
	}
	summary 443 10 2 2 2 0
	summary 18853 80 8 8 8 8
	summary 18854 4 1 1 0 0
	summary 18855 2 1 0 0 0
	jq -se '[.[] | select(."quic.conflict"==1 and ."quic.connection.number"==null) | .packet] == [4,13,30,43,50,63,72,81]' "$$dir/18853.json" >/dev/null

	inspect() { timeout 10 $(INSPECT) "$$sample" --decode quic 443 "$$@"; }
	inspect --where 'quic.first_handshake && quic.handshake_time<0.002' |
	  jq -se 'length==2 and .[0].packet==9 and .[0]."quic.handshake_time"=="0.001137000" and .[0]."quic.initial_in"==8' >/dev/null
	inspect --latency --by quic.long.version |
	  jq -se '[.[]|select(.kind=="latency_group")|[.value,.low,.samples]]==[["1","0.002051000",1],["1798521807","0.001137000",1]]' >/dev/null
	inspect --values quic.long.version |
	  jq -se '[.[]|select(.kind=="field_value")|[.occurrences,.packets]]==[[5,3],[5,3]]' >/dev/null
	inspect --interval 1 --sum quic.long.wire_length,quic.time_ticks |
	  jq -se '.[0].events==10 and .[0].packets==6 and [.[0].measures[].sum]==["4615","3188"]' >/dev/null
	inspect --capture --where quic.first_handshake >"$$dir/selected"
	$(EDITCAP) -F pcap -r "$$sample" "$$dir/expected" 2 9
	cmp "$$dir/selected" "$$dir/expected"
	inspect --capture-flows --where quic.connection.number=1 >"$$dir/flows"
	$(EDITCAP) -F pcap -r "$$sample" "$$dir/expected" 8-14
	cmp "$$dir/flows" "$$dir/expected"
	timeout 10 $(INSPECT) --filters | jq -se 'any(.[]; .name=="quic.long.version" and .scope=="quic" and .tsv and .values)' >/dev/null
	refuse() {
	    status=0
	    timeout 10 $(INSPECT) "$$sample" "$$@" >"$$dir/refused" 2>/dev/null || status=$$?
	    test "$$status" = 2 && ! test -s "$$dir/refused"
	}
	refuse --follow 1 --large --decode quic
	refuse --decode tcp 443 --where quic.time

	# Snap length cuts the destination ID. First UDP payload starts at
	# offset 82 in classic Ethernet PCAP, then type and version.
	$(EDITCAP) -s 48 -F pcap -r "$$sample" "$$dir/snap" 1
	timeout 10 $(INSPECT) "$$dir/snap" --decode quic 443 |
	  jq -se '.[0]."quic.long.status"==2 and .[-1].truncated==1 and .[-1].connections==0' >/dev/null
	$(EDITCAP) -F pcap -r "$$sample" "$$dir/initial" 1
	cp "$$dir/initial" "$$dir/unknown"
	printf '\0\0\0\167' | dd of="$$dir/unknown" conv=notrunc bs=1 seek=83 status=none
	timeout 10 $(INSPECT) "$$dir/unknown" --decode quic 443 |
	  jq -se '.[0]."quic.long.status"==4 and .[-1].unsupported==1 and .[-1].connections==0' >/dev/null

	# Distinct client IDs, one UDP tuple. Never reuse a lost identity.
	{
	    head -c24 "$$dir/initial"
	    for attempt in {1..9} 1; do
	        cp "$$dir/initial" "$$dir/edit"
	        printf '%b' "\\$$(printf '%03o' "$$attempt")" | dd of="$$dir/edit" conv=notrunc bs=1 seek=107 status=none
	        tail -c+25 "$$dir/edit"
	    done
	} >"$$dir/full"
	status=0
	timeout 10 $(INSPECT) "$$dir/full" --decode quic 443 >"$$dir/full.json" || status=$$?
	test "$$status" = 4
	jq -se '.[-1].connections==8 and .[-1].limits==2 and [.[] | select(."quic.history_lost"==1) | .packet]==[9,10]' "$$dir/full.json" >/dev/null
	echo 'QUIC long-header correlation matched 96 headers across four ports'
