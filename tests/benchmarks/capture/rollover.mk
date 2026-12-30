# The short check reuses the inspector built by tests/peers.
# Regenerate identical input for each reader to bound disk usage.
.PHONY: rollover rollover-small
rollover-small: generator
rollover-small: MODES = w x
rollover-small: REPEATS = [6,11]
rollover-small: BLOCKS = 3
rollover: programs
rollover: MODES = W X
rollover: REPEATS = [6,262151,262154]
rollover: BLOCKS = 131074
rollover: MEASURE = $(TIME) -f '%C %e s %U user %S system %M KiB'
rollover rollover-small:
	@ulimit -s 4096; for mode in $(MODES); do \
	  prefix=build/rollover-$$mode; \
	  generate() { timeout 400 build/benchmarks/capture/capture_bench "$$mode" </dev/null; }; \
	  generate | timeout 400 $(MEASURE) build/inspect/inspect /dev/stdin --tcp --expert >$$prefix.jsonl; \
	  jq -es --argjson repeats '$(REPEATS)' --argjson blocks $(BLOCKS) -f tests/benchmarks/capture/rollover.jq $$prefix.jsonl; \
	  generate | timeout 400 $(MEASURE) build/inspect/inspect /dev/stdin --tcp --tsv tcp.seq,tcp.ack,tcp.analysis.acks_frame,tcp.analysis.retransmission,tcp.analysis.spurious_retransmission \
	    | tail -n+2 >$$prefix.tsv; \
	  generate | timeout 400 $(MEASURE) $(TSHARK) -n -r - -o tcp.desegment_tcp_streams:FALSE -o ip.check_checksum:TRUE -o tcp.check_checksum:TRUE \
	    -T fields -e frame.number -e tcp.seq_raw -e tcp.ack_raw -e tcp.analysis.acks_frame -e tcp.analysis.retransmission -e tcp.analysis.spurious_retransmission \
	    -e ip.checksum.status -e tcp.checksum.status >$$prefix.reference; \
	  awk -F '\t' -v blocks=$(BLOCKS) -v reference=$$prefix.reference -f tests/benchmarks/capture/rollover.awk $$prefix.tsv; \
	done
