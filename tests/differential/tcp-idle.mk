# Compare all empty probes and their replies against raw TCP sequence
# and clock evidence, including the sender with SND.NXT equal to zero.
.PHONY: tcp-idle
compare: tcp-idle
tcp-idle:
	mkdir -p $(D)
	@ulimit -s 3072; \
	  fields=tcp.analysis.keep_alive,tcp.analysis.keep_alive_ack,tcp.analysis.keep_alive_frame,tcp.analysis.keep_alive_candidates,tcp.analysis.keep_alive_delay_ticks; \
	  for family in 4 6; do \
	    capture=tests/tcp_linux/idle-$$family.pcap; \
	    target=$(D)/idle-$$family; \
	    timeout 10 $(TSHARK) -n -r "$$capture" -Y tcp -o tcp.relative_sequence_numbers:FALSE -T fields \
	      -e frame.number -e frame.time_epoch -e tcp.srcport -e tcp.dstport -e tcp.flags -e tcp.seq_raw -e tcp.ack_raw -e tcp.len \
	      | awk -f $(SRC)/tcp-idle.awk >"$$target.tsv"; \
	    timeout 10 $(INSPECT) "$$capture" --tcp --tsv "$$fields" --where 'tcp.analysis.keep_alive || tcp.analysis.keep_alive_ack' \
	      | tail -n +2 | diff -u "$$target.tsv" -; \
	    timeout 10 $(INSPECT) "$$capture" --tcp --tsv tcp.analysis.keep_alive_frame --where 'tcp.analysis.keep_alive_delay>0' \
	      | tail -n +2 | cmp - <(awk -F'\t' '$$3 {print $$1 "\t" $$4}' "$$target.tsv"); \
	    timeout 10 $(INSPECT) "$$capture" --tcp --capture-exchanges --where tcp.analysis.keep_alive_ack >"$$target.pcap"; \
	    timeout 10 $(EDITCAP) -r -F nsecpcap "$$capture" "$$target.extracted" $$(cut -f1 "$$target.tsv"); \
	    cmp "$$target.pcap" "$$target.extracted"; \
	    first=$$(timeout 10 $(TSHARK) -n -r "$$capture" -Y 'tcp.dstport==18183 && tcp.flags.syn==1' -T fields -e frame.number); \
	    timeout 10 $(INSPECT) "$$capture" --follow "$$first" --sequence | jq -es --arg trial wrapped -f $(SRC)/tcp-idle.jq >/dev/null; \
	    omitted=$$(sed -n '2p' "$$target.tsv"|cut -f1); \
	    timeout 10 $(EDITCAP) -F nsecpcap "$$capture" "$$target.gap" "$$omitted"; \
	    disputed='tcp.analysis.keep_alive_ack && tcp.analysis.keep_alive_candidates>1'; \
	    timeout 10 $(INSPECT) "$$target.gap" --tcp --expert --where "$$disputed" | jq -es --arg trial disputed -f $(SRC)/tcp-idle.jq >/dev/null; \
	    timeout 10 $(INSPECT) "$$target.gap" --tcp --capture-exchanges --where "$$disputed" >"$$target.disputed"; \
	    test "$$(timeout 10 $(TSHARK) -n -r "$$target.disputed" -T fields -e frame.number)" = 1; \
	    timeout 10 $(INSPECT) examples/streams/idle-$$family.pcap --tcp --tsv "$$fields" \
	      --where 'tcp.analysis.keep_alive || tcp.analysis.keep_alive_ack' | tail -n +2 | \
	      awk -F'\t' '$$2!=1 || $$3 || $$4 || $$5!=NR || $$6 {bad=1} END{exit bad || NR!=3}'; \
	  done
