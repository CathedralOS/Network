# Compare every segment, including ACK-only packets and repeated bytes.
.PHONY: tcp-analysis
compare: tcp-analysis
tcp-analysis: tcp-windows handshake-latency
	ulimit -s 3072; for sample in window stalled; do \
	  timeout 10 $(INSPECT) $(D)/$$sample.pcap --tcp --tsv tcp.window,tcp.window_size_scalefactor,tcp.window_size,tcp.analysis.bytes_in_flight,tcp.analysis.window_full,tcp.analysis.zero_window,tcp.analysis.zero_window_probe,tcp.analysis.window_update | tail -n+2 | diff -u $(D)/$$sample.tsv -; \
	done
	# TShark times packet 70 against a retransmitted boundary and packet 11 at RST.
	# Keep those two differences explicit. Compare all other rows without changes.
	ulimit -s 3072; for capture in $(D)/window.pcap $(D)/stalled.pcap $(D)/opening-proxy.pcap $(SRC)/joins.pcap; do \
	  target=$(D)/tcp-$$(basename "$$capture"); \
	  timeout 10 $(TSHARK) -n -r "$$capture" -Y tcp -T fields -e frame.number -e tcp.stream -e tcp.analysis.acks_frame -e tcp.analysis.ack_rtt >"$$target.reference"; \
	  exceptional=0; case "$$capture" in \
	    */stalled.pcap) exceptional=70; grep -Fxq "$$(printf '70\t0\t68\t0.042015000')" "$$target.reference" ;; \
	    */opening-proxy.pcap) exceptional=11; grep -Fxq "$$(printf '11\t0\t10\t0.000055000')" "$$target.reference" ;; \
	  esac; \
	  awk -F '\t' -v packet="$$exceptional" 'BEGIN{OFS=FS} $$1==packet {$$3=$$4=""} {print}' "$$target.reference" >"$$target.expected"; \
	  timeout 10 $(INSPECT) /dev/stdin --tcp --tsv tcp.stream,tcp.analysis.acks_frame,tcp.analysis.ack_rtt <"$$capture" | tail -n+2 | diff -u "$$target.expected" -; \
	done
	# Independent endpoints and integer microsecond differences avoid rounding epoch doubles.
	timeout 10 $(TSHARK) -n -r $(D)/stalled.pcap -Y 'tcp.analysis.zero_window || tcp.analysis.window_update' -T fields -e frame.number -e frame.time_epoch -e tcp.srcport -e tcp.window_size_value | awk -F '\t' 'BEGIN {OFS=FS} {split($$2,stamp,"[.]"); if (NR==1) {first=$$1; sender=$$3; epoch=stamp[1]; start=substr(stamp[2],1,6)} if ($$3!=sender) exit 1; if ($$4==0) reports++; else print $$1,first,reports,(stamp[1]-epoch)*1000000+substr(stamp[2],1,6)-start} END {if (NR!=3) exit 1}' >$(D)/stall-reference.tsv
	printf '74\t70\t2\t1312004\n' | cmp - $(D)/stall-reference.tsv
	timeout 10 $(INSPECT) /dev/stdin --tcp --tsv tcp.analysis.zero_window_start,tcp.analysis.zero_window_reports,tcp.analysis.zero_window_time_ticks --flows 1 --where 'tcp.analysis.zero_window_reopened && tcp.analysis.zero_window_time>=1.312004' <$(D)/stalled.pcap | tail -n+2 | cmp - $(D)/stall-reference.tsv
	timeout 10 $(INSPECT) $(D)/stalled.pcap --tcp --where tcp.analysis.zero_window_start | jq -es 'map(.packet)==[70,72,74,null] and .[0]["tcp.analysis.zero_window_reports"]==1 and .[1]["tcp.analysis.zero_window_time"]==null and .[2]["tcp.analysis.zero_window_probes"]==0 and .[3].stalls==1 and .[3].reopened==1 and .[3].timed_stalls==1 and .[3].abandoned_stalls==0 and .[3].open_stalls==0'
	timeout 10 $(EDITCAP) -r $(D)/stalled.pcap $(D)/still-closed.pcapng 1-73
	timeout 10 $(INSPECT) $(D)/still-closed.pcapng --tcp --where tcp.analysis.zero_window_reopened | jq -es 'length==1 and .[0].selected==0 and .[0].stalls==1 and .[0].reopened==0 and .[0].open_stalls==1'
	# Compare every transition against the same capacity-sized trace.
	for sample in window stalled opening-proxy; do \
	  timeout 10 $(INSPECT) $(D)/$$sample.pcap --tcp | jq -c 'del(.flow_capacity)' >$(D)/$$sample.full; \
	  timeout 10 $(INSPECT) $(D)/$$sample.pcap --tcp --flows 9 | jq -c 'del(.flow_capacity)' | cmp - $(D)/$$sample.full; \
	done
	timeout 10 $(INSPECT) $(D)/stalled.pcap --tcp --where 'tcp.analysis.behind || tcp.analysis.zero_window || tcp.analysis.window_update' | jq -es 'map(.packet)==[69,70,72,74,null] and .[0]["tcp.analysis.behind"]==1024 and .[0]["tcp.analysis.discarded"]==1 and .[1]["tcp.analysis.acks_frame"]==null and .[4].kind=="tcp_analysis_summary" and .[4].discarded==1 and .[4].window_full==79 and .[4].selected==4 and .[4].segments==169'
	timeout 10 $(INSPECT) $(D)/opening-proxy.pcap --tcp --where 'tcp.flags.reset=true' | jq -es 'length==5 and .[0].packet==11 and .[0]["tcp.analysis.discarded"]==1 and all(.[]; has("tcp.window_size")|not) and .[4].conversations==9 and .[4].discarded==4'
	timeout 10 $(INSPECT) $(D)/stalled.pcap --tcp --values tcp.window_size --capacity 16 --where tcp.analysis.zero_window | jq -es 'length==3 and .[0].value=="0" and .[0].occurrences==2 and .[1].missing==0 and .[2].selected==2'
	timeout 10 $(INSPECT) $(SRC)/joins.pcap --decode tcp 51008 --tsv tcp.stream,tcp.analysis.acks_frame,tcp.analysis.ack_rtt --flows 8 --where 'tcp.src_port=443 && tcp.analysis.ack_rtt>=0.003' | tail -n+2 | cmp - <(printf '18\t7\t17\t0.003000000\n')
	timeout 10 $(INSPECT) $(SRC)/joins.pcap --tcp --latency --where 'tcp.analysis.acks_frame && flow.reverse=true' | jq -es 'length==4 and .[2].field=="tcp.analysis.ack_rtt" and .[2].samples==2 and .[2].p50.low_packet==18 and .[2].p95.high_packet==4 and .[3].pending==5 and .[3].acknowledged==4'
	timeout 10 $(INSPECT) $(D)/opening-backward.pcap --tcp --latency | jq -es 'length==3 and .[1].samples==1 and .[1].missing==1 and .[1].excluded==1 and .[2].acknowledged==2'
	timeout 10 $(INSPECT) --filters | jq -es '[.[] | select(.scope=="tcp")] | length==57 and all(.[];.tsv==true) and any(.[];.name=="tcp.analysis.ack_rtt" and .type=="duration_seconds" and .values==false)'
	for arguments in '--tcp --latency --capacity 99' '--decode tls 443 --tsv tcp.window_size' '--decode tcp 0' '--follow 1 --large --decode tcp' '--tcp --values tcp.analysis.ack_rtt' '--where tcp.analysis.ack_rtt' '--tcp --where http.time' '--tcp --tsv tcp.analysis.ack_rtt --flows 0'; do \
	  status=0; timeout 10 $(INSPECT) $(HTTP_INPUT) $$arguments >$(D)/tcp-analysis-errors 2>/dev/null || status=$$?; test $$status = 2 && test ! -s $(D)/tcp-analysis-errors; \
	done

# The duplicate-ACK flag can occur twice in TShark's tree on a single frame.
# Compare the first occurrence. Every reference column is scalar.
.PHONY: tcp-feedback
compare: tcp-feedback
tcp-feedback: tcp-analysis
	timeout 10 $(TEXT2PCAP) -q -l 101 $(SRC)/tcp-feedback.hex $(D)/tcp-feedback.pcapng
	timeout 10 $(TSHARK) -n -r $(D)/tcp-feedback.pcapng -o tcp.check_checksum:TRUE -o ip.check_checksum:TRUE -Y 'tcp.checksum.status==1 && ip.checksum.status==1' -T fields -e frame.number | cmp - <(seq 16)
	ulimit -s 3072; for capture in $(D)/{window,stalled,opening-proxy}.pcap $(D)/tcp-feedback.pcapng; do \
	  timeout 10 $(TSHARK) -n -r "$$capture" -o tcp.relative_sequence_numbers:FALSE -Y tcp -T fields -E occurrence=f -e frame.number -e tcp.stream -e tcp.time_relative -e tcp.time_delta -e tcp.options.timestamp.tsval -e tcp.options.timestamp.tsecr -e tcp.options.sack.count -e tcp.options.sack.dsack -e tcp.options.sack.dsack_le -e tcp.options.sack.dsack_re -e tcp.analysis.duplicate_ack -e tcp.analysis.duplicate_ack_frame -e tcp.analysis.duplicate_ack_num >"$$capture.feedback"; \
	  timeout 10 $(INSPECT) "$$capture" --tcp --tsv tcp.stream,tcp.time_relative,tcp.time_delta,tcp.options.timestamp,tcp.options.timestamp_echo,tcp.options.sack.count,tcp.options.sack.dsack,tcp.options.sack.dsack_le,tcp.options.sack.dsack_re,tcp.analysis.duplicate_ack,tcp.analysis.duplicate_ack_frame,tcp.analysis.duplicate_ack_num | tail -n+2 | diff -u "$$capture.feedback" -; \
	done
	timeout 10 $(INSPECT) $(D)/tcp-feedback.pcapng --tcp --where 'tcp.options.sack.count>0 && tcp.time_relative>=0.000006' | jq -es 'map(.packet)==[7,8,9,11,null] and .[1]["tcp.analysis.duplicate_ack_frame"]==5 and .[1]["tcp.analysis.duplicate_ack_num"]==2 and .[2]["tcp.options.sack.dsack_le"]==1003 and .[2]["tcp.analysis.sack_gap"]==null and .[3]["tcp.analysis.sack_gap"]==2 and .[4].duplicate_acks==3 and .[4].selective_acks==4 and .[4].duplicate_sacks==2'
	timeout 10 $(INSPECT) $(D)/tcp-feedback.pcapng --tcp --where 'frame.number in {4..6}' | jq -es 'length==4 and .[0]["tcp.analysis.timestamp_delta"]==0 and .[1]["tcp.analysis.timestamp_echo_repeated"]==1 and .[1]["tcp.analysis.timestamp_echo_candidate"]==null and .[2]["tcp.analysis.timestamp_delta"]==4 and .[2]["tcp.analysis.timestamp_echo_candidate"]==5'
	timeout 10 $(INSPECT) $(D)/stalled.pcap --tcp --where 'tcp.options.sack.dsack' | jq -es 'length==2 and .[0].packet==70 and .[0]["tcp.options.sack.dsack_le"]==1327185752 and .[0]["tcp.options.sack.dsack_re"]==1327186776 and .[0]["tcp.analysis.ack_rtt"]==null'
	timeout 10 $(INSPECT) $(D)/opening-backward.pcap --tcp --where 'frame.number=3' | jq -es 'length==2 and .[0]["tcp.time_delta"]==null and .[0]["tcp.time_relative"]==null'
	timeout 10 $(INSPECT) $(D)/tcp-feedback.pcapng --tcp --tsv tcp.analysis.sack_bytes,tcp.analysis.sack_gap --where 'tcp.analysis.sack_bytes' | cmp - <(printf 'packet\ttcp.analysis.sack_bytes\ttcp.analysis.sack_gap\n7\t1\t1\n8\t3\t1\n9\t0\t\n11\t4\t2\n')
	timeout 10 $(INSPECT) $(D)/tcp-feedback.pcapng --tcp --values tcp.time_delta_ticks | jq -es '.[0].value=="1000" and .[0].occurrences==15 and .[1].value=="0" and .[1].occurrences==1 and .[2].present==16'
	timeout 10 $(INSPECT) $(D)/tcp-feedback.pcapng --tcp --tsv tcp.analysis.sack_bytes --where 'tcp.analysis.sack_bytes>=tcp.analysis.sack_gap' | cmp - <(printf 'packet\ttcp.analysis.sack_bytes\n7\t1\n8\t3\n11\t4\n')

.PHONY: tcp-repeats
compare: tcp-repeats
tcp-repeats: tcp-analysis
	awk -f $(SRC)/repeats.awk $(SRC)/tcp-feedback.hex >$(D)/repeats.hex
	timeout 10 $(TEXT2PCAP) -q -l 101 $(D)/repeats.hex $(D)/repeats.pcapng
	ulimit -s 3072; for capture in $(D)/repeats.pcapng $(D)/stalled.pcap $(D)/window.pcap; do \
	  timeout 10 $(TSHARK) -n -r "$$capture" -Y tcp -T fields -E occurrence=f -e frame.number -e tcp.analysis.retransmission -e tcp.analysis.fast_retransmission -e tcp.analysis.spurious_retransmission >"$$capture.repeats"; \
	  timeout 10 $(INSPECT) /dev/stdin --tcp --tsv tcp.analysis.retransmission,tcp.analysis.fast_retransmission,tcp.analysis.spurious_retransmission <"$$capture" | tail -n+2 | diff -u "$$capture.repeats" -; \
	done
	timeout 10 $(INSPECT) $(D)/repeats.pcapng --tcp --tsv tcp.analysis.repeat_ack_frame,tcp.analysis.repeat_dup_acks,tcp.analysis.repeat_ack_delay_ticks --where 'tcp.analysis.retransmission && tcp.analysis.repeat_ack_delay<0.020' | tail -n+2 | cmp - <(printf '9\t8\t2\t1000\n11\t10\t0\t1000\n13\t10\t0\t3000\n')
	timeout 10 $(INSPECT) $(D)/repeats.pcapng --tcp --flows 1 --where 'tcp.analysis.fast_retransmission || tcp.analysis.spurious_retransmission' | jq -es 'map(.packet)==[9,11,null] and .[0]["tcp.analysis.repeat_ack_frame"]==8 and .[1]["tcp.analysis.repeat_dup_acks"]==0'

# Normalize TShark's overlapping labels to the most specific repeat.
# Only the stalled trace reopens a window in this set of fixtures.
.PHONY: tcp-diagnosis
compare: tcp-diagnosis
tcp-diagnosis: tcp-repeats
	ulimit -s 3072; for capture in $(D)/repeats.pcapng $(D)/stalled.pcap $(D)/window.pcap; do \
	  timeout 10 $(TSHARK) -n -r "$$capture" -Y tcp -T fields -E occurrence=f -e frame.number -e tcp.analysis.retransmission -e tcp.analysis.fast_retransmission -e tcp.analysis.spurious_retransmission -e tcp.analysis.duplicate_ack -e tcp.options.sack.dsack -e tcp.analysis.zero_window -e tcp.analysis.zero_window_probe -e tcp.analysis.window_update | \
	    awk -F '\t' 'BEGIN{OFS=FS} $$2 {print $$1,($$3?"tcp.fast_retransmission":$$4?"tcp.spurious_retransmission":"tcp.retransmission")} $$5 {print $$1,"tcp.duplicate_ack"} $$6 {print $$1,"tcp.duplicate_sack"} $$7 {print $$1,"tcp.zero_window"} $$8 {print $$1,"tcp.zero_window_probe"} $$9 {print $$1,"tcp.zero_window_reopened"}' >"$$capture.diagnosis"; \
	  timeout 10 $(INSPECT) /dev/stdin --tcp --expert <"$$capture" | jq -r 'select(.kind=="tcp_expert") | .packet as $$packet | .findings[] | [$$packet,.name] | @tsv' | diff -u "$$capture.diagnosis" -; \
	done
	timeout 10 $(INSPECT) $(D)/stalled.pcap --decode tcp 44058 --expert --flows 1 --where 'frame.number>=73' | jq -es 'length==2 and .[0].packet==74 and .[0]["tcp.analysis.zero_window_start"]==70 and .[0].findings==[{"name":"tcp.zero_window_reopened","severity":"note"}] and .[1].kind=="tcp_expert_summary" and .[1].matching==97 and .[1].selected==1 and .[1].notes==1 and .[1].warnings==0'
	timeout 10 $(INSPECT) $(D)/repeats.pcapng --tcp --expert | jq -es '.[-1].matching==15 and .[-1].selected==7 and .[-1].warnings==3 and .[-1].notes==5 and .[-1].omitted_findings==0 and .[-2].packet==14 and (.[-2].findings|length)==2'
