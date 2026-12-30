.PHONY: clocks
clocks:
	mkdir -p $(D)
	for file in tools/segments/fixtures/nano.pcap tools/segments/fixtures/clocks.pcapng; do \
	  timeout 10 $(TSHARK) -n -r "$$file" -Y 'frame.time_epoch>=1.000123 && frame.time_epoch<4' -T fields -e frame.number -e frame.time_epoch >$(D)/clock.reference; \
	  timeout 10 $(INSPECT) "$$file" --tsv frame.time_epoch --where 'frame.time_epoch>=1.000123 && frame.time_epoch<4' >$(D)/clock.actual; \
	  test "$$(wc -l <$(D)/clock.reference)" -ge 2; \
	  tail -n +2 $(D)/clock.actual | diff -u $(D)/clock.reference -; \
	done
	timeout 10 $(INSPECT) tools/segments/fixtures/nano.pcap --tsv frame.time_epoch --where 'frame.time_epoch in {1.000122999..1.000123,2}' | cmp - <(printf 'packet\tframe.time_epoch\n1\t1.000122999\n2\t1.000123000\n4\t2.000000000\n')
	timeout 10 $(INSPECT) tools/inspect/fixtures/section-selection.pcapng --tsv frame.time_epoch | cmp - <(printf 'packet\tframe.time_epoch\n1\t\n2\t56.5029296875\n')
	timeout 10 $(INSPECT) tools/inspect/fixtures/section-selection.pcapng --where 'frame.time_epoch>56.502929687 && frame.time_epoch<56.502929688' | jq -es 'map(.packet)==[2]'
	timeout 10 $(INSPECT) tools/inspect/fixtures/section-selection.pcapng --where '!frame.time_epoch' | jq -es 'map(.packet)==[1]'
	timeout 10 $(INSPECT) tools/segments/fixtures/nano.pcap --capture --where 'frame.time_epoch=1.000123' | timeout 10 $(INSPECT) /dev/stdin --tsv frame.time_epoch | cmp - <(printf 'packet\tframe.time_epoch\n1\t1.000123000\n')
	status=0; timeout 10 $(INSPECT) tools/segments/fixtures/nano.pcap --where 'frame.time_epoch=1e0' || status=$$?; test $$status = 2
	timeout 10 $(INSPECT) --filters | jq -es 'any(.[]; .name=="frame.time_epoch" and .type=="epoch_seconds" and .tsv and .bare)'
