# Two independent clock readings, in the same order as inspect --compare.
.PHONY: calibrated calibrated-compare
merge-check: calibrated
compare: calibrated-compare
ADJUST := $(S) merge --calibrate
PAIR := $(FIX)/nano.pcap $(FIX)/clocks.pcapng
EDITCAP ?= editcap
calibrated: build
	(ulimit -s 6144; $(ADJUST) 0 0 4.0004 4 $(PAIR)) >$(D)/drift.pcapng 2>$(D)/drift.log
	jq -es 'length==6 and .[0]=={"kind":"calibration","input":2,"reference_start":"0.000000000","measured_start":"0.000000000","reference_end":"4.000400000","measured_end":"4.000000000"} and .[4].section==1 and .[5].packets==8' $(D)/drift.log
	$(S) merge $(D)/drift.pcapng >$(D)/drift.again 2>/dev/null
	cmp $(D)/drift.pcapng $(D)/drift.again
	# Check the signed offset and the first right tick without relying on
	# a tool's negative decimal timestamp convention. The right IDBs begin
	# at 72 and 116. The first EPB is at 160 and uses the binary input.
	$(ADJUST) -2.999999999 0 1.000000001 4 $(PAIR) >$(D)/negative.pcapng 2>/dev/null
	test "$$(od -An -j136 -N1 -tu1 $(D)/negative.pcapng)" -eq 9
	test "$$(od -An --endian=little -j144 -N8 -td8 $(D)/negative.pcapng)" -eq -3
	od -An --endian=little -j168 -N12 -tu4 $(D)/negative.pcapng | xargs | grep -qx '2 0 1'
	# The unrounded input order must be checked. Reverse two adjacent
	# nanoseconds that project to the same corrected tick.
	{ head -c 24 $(FIX)/nano.pcap; dd if=$(FIX)/nano.pcap bs=1 skip=72 count=48 status=none; dd if=$(FIX)/nano.pcap bs=1 skip=24 count=48 status=none; } >$(D)/reversed
	rc=0; $(ADJUST) 0 0 0.000000001 4 $(F) $(D)/reversed >/dev/null 2>/dev/null || rc=$$?; test $$rc = 9
	rc=0; $(ADJUST) 0 1 1 2 $(PAIR) >$(D)/early 2>/dev/null || rc=$$?; test $$rc = 10; test ! -s $(D)/early
	rc=0; $(ADJUST) 0 0 1 2 $(PAIR) >$(D)/late 2>$(D)/late.log || rc=$$?; test $$rc = 10
	tail -1 $(D)/late.log | jq -e '.packets==3'
	for args in '0 0 1 0 $(PAIR)' '0 0 1 1 $(F)' '0 0 1 1 $(PAIR) $(F)' '0 0 . 1 $(PAIR)' '0 0 1.0000000001 1 $(PAIR)' '1.5 0 18446744074.8 1 $(D)/absent $(F)'; do \
	  rc=0; $(ADJUST) $$args >$(D)/bad-calibration 2>/dev/null || rc=$$?; test $$rc = 2; test ! -s $(D)/bad-calibration; \
	done

calibrated-compare: calibrated
	timeout 10 $(TSHARK) -nr $(D)/drift.pcapng -Tfields -e frame.time_epoch -e frame.interface_id | diff -u - <(printf '0.000000000\t2\n1.000122999\t0\n1.000123000\t0\n1.000123001\t0\n1.000223012\t1\n2.000000000\t0\n2.000200000\t2\n4.000400000\t3\n')
	# Undo editcap's shift. A merge of two original captures is the
	# independent reference, including ties and repeated timestamps.
	timeout 10 $(EDITCAP) -F nsecpcap -t 2.300001111 tests/differential/joins.pcap $(D)/shifted
	$(ADJUST) 1 3.300001111 4 6.300001111 tests/differential/joins.pcap $(D)/shifted >$(D)/adjusted 2>$(D)/adjusted.log
	timeout 10 $(MERGECAP) -I none -F pcapng -w $(D)/baseline tests/differential/joins.pcap tests/differential/joins.pcap
	for version in adjusted baseline; do \
	  timeout 10 $(TSHARK) -nr $(D)/$$version -Tfields -e frame.time_epoch -e frame.interface_id -e frame.len -e frame.cap_len >$(D)/$$version.tsv; \
	  timeout 10 $(EDITCAP) -F nsecpcap $(D)/$$version $(D)/$$version.pcap; \
	done
	test "$$(wc -l <$(D)/adjusted.tsv)" = 38
	diff -u $(D)/baseline.tsv $(D)/adjusted.tsv
	cmp $(D)/{baseline,adjusted}.pcap
