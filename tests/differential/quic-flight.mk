# Clear QUIC headers only. Use TShark for UDP and clocks, without interpreting QUIC.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
INSPECT ?= build/inspect/inspect
OMEGA ?= omega
TSHARK ?= tshark
EDITCAP ?= editcap
D ?= build/differential

.PHONY: check
check:
	dir=$(D)/quic-flight
	mkdir -p "$$dir"
	gzip -dc tests/differential/quic-flight.pcap.gz >"$$dir/doq"
	timeout 120 $(OMEGA) build --build-dir "$$dir/routes" tests/differential/quic_routes/build.omg </dev/null
	ulimit -s 4096
	timeout 15 $(TSHARK) -n --disable-protocol quic -r "$$dir/doq" -T fields -e frame.number -e frame.time_epoch \
	  -e udp.stream -e udp.srcport -e udp.dstport -e udp.payload |
	  LC_ALL=C awk -v routes=1 -f tests/differential/quic-flight.awk |
	  timeout 10 "$$dir/routes/quic_routes"
	echo 'QUIC destination spans and packet boundaries matched 87 DoQ datagrams'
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
	    timeout 15 $(TSHARK) -n --disable-protocol quic -r "$$file" -T fields -e frame.number -e frame.time_epoch >"$$dir/clock"
	    awk -f tests/differential/quic-attempt.awk "$$dir/clock" "$$dir/$$port.ref" >"$$dir/$$port.attempts"
	    timeout 10 $(INSPECT) "$$file" --decode quic "$$port" --attempts |
	      jq -r 'select(.kind=="quic_attempt") | [."quic.connection.number",."udp.stream",."quic.long.version",."quic.initial_in",.status,
	        ."quic.response_in",."quic.time_ticks",."quic.handshake_in",."quic.handshake_time_ticks",.last,.last_index,.long_headers,
	        .packets,.client_bytes,.server_bytes,.client_initials,.timed_gaps,.min_gap_ticks,.max_gap_ticks] | @tsv' |
	      diff -u "$$dir/$$port.attempts" -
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
	inspect --attempts --where 'quic.first_handshake && udp.stream=1' |
	  jq -se 'length==2 and .[0]."quic.connection.number"==1 and .[0].matching_headers==1 and .[0].long_headers==5 and .[0].handshake_index==2 and .[-1].selected_attempts==1' >/dev/null
	timeout 10 $(INSPECT) /dev/stdin --decode quic 18853 --attempts --where quic.conflict <"$$dir/doq" |
	  jq -se 'length==1 and .[0].selected_attempts==0 and .[0].selected_unlinked==8' >/dev/null
	refuse --decode tcp 443 --attempts
	refuse --decode quic 443 --attempts --latency
	refuse --decode quic 443 --attempts --where http.request.method
	status=0
	timeout 10 $(INSPECT) "$$dir/full" --decode quic 443 --attempts >"$$dir/refused" 2>/dev/null || status=$$?
	test "$$status" = 4
	test ! -s "$$dir/refused"
	# Fill every history in the 4,096-flow capture index. Change the UDP
	# source port and first client ID byte in offline copies, no disk spool.
	od -An -tu1 -v "$$dir/initial" | LC_ALL=C awk '
	  {for (offset=1;offset<=NF;offset++) bytes=bytes sprintf("%c",$$offset)}
	  END {
	    header=substr(bytes,1,24)
	    prefix=substr(bytes,25,50)
	    between=substr(bytes,77,31)
	    tail=substr(bytes,109)
	    printf "%s",header
	    for (port=30000;port<34096;port++) {
	      for (attempt=1;attempt<=8;attempt++)
	        printf "%s%c%c%s%c%s",prefix,int(port/256),port%256,between,attempt,tail
	    }
	  }' |
	timeout 45 $(INSPECT) /dev/stdin --decode quic 443 --attempts --where 'quic.connection.number=32767' |
	  jq -se 'length==2 and .[0]."udp.stream"==4095 and .[0]."quic.initial_in"==32768 and .[0].status=="unanswered" and .[-1].selected_attempts==1 and .[-1].connections==32768 and .[-1].limits==0' >/dev/null
	echo 'QUIC long-header correlation matched 96 headers across four ports'
