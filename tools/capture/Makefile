# Invoke explicitly at the repository root. Default tests never open lo.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
OMEGA ?= omega
D := build/capture
C := timeout 10 $(D)/capture
SRC := tools/capture
.PHONY: check build denial

check: build
	@for args in "sender sender 192.0.2.1 443 2 1 --pcapng" "sender tap1 192.0.2.1 443 2 1" "sender any 192.0.2.1 443 2 1 --pcapng"; do \
	  status=0; $(C) --pair $$args </dev/null >$(D)/invalid-device 2>$(D)/invalid-error || status=$$?; \
	  test $$status = 2; test ! -s $(D)/invalid-device; \
	done
	@for args in "any 192.0.2.1" "lo 192.0.2.1" "recorder bad.test" "recorder 2001:db8::1/64"; do \
	  status=0; $(C) --interface $$args 443 2 1 </dev/null >$(D)/invalid-device 2>$(D)/invalid-error || status=$$?; \
	  test $$status = 2; test ! -s $(D)/invalid-device; \
	done
	$(MAKE) -f tools/segments/Makefile check
	timeout 120 $(OMEGA) build --build-dir $(D)/inspect tools/inspect/build.omg </dev/null
	timeout 10 $(D)/inspect/inspect build/segments/mixed.pcapng | jq -es 'length==17 and .[0].time=={"ticks":"1024","resolution":138,"offset_seconds":"-1"} and .[8].time=={"ticks":"123","resolution":6,"offset_seconds":"1"} and .[15].interface==8 and .[15].time=={"ticks":"3072","resolution":138,"offset_seconds":"1"}'
	$(C) --offline $(SRC)/loopback.pcap 58322 10 2 </dev/null >$(D)/selected.pcap 2>$(D)/stats
	cmp $(SRC)/selected.pcap $(D)/selected.pcap
	grep -Fq '"examined":7,"written":3,"timed_out":false,"received":null,"dropped":null,"interface_dropped":null' $(D)/stats
	jq -e '.stop=="eof" and .rejected==4 and .late_reads==0 and .idle_polls==0 and .failed_packets==0 and .ticks_per_second>0 and .dump_ticks>=.longest_dump_ticks' $(D)/stats
	dir=$$(mktemp -d $(D)/rotated.XXXXXX); \
	  $(C) --offline $(SRC)/loopback.pcap 58322 10 2 </dev/null 2>$(D)/rotation-stats | \
	    timeout 10 build/segments/segments split "$$dir" 1 256 3 2>$(D)/segments-stats | \
	    timeout 10 $(D)/inspect/inspect /dev/stdin --conversations >$(D)/live.jsonl; \
	  timeout 10 build/segments/segments join "$$dir"/*.pcap 2>$(D)/replay-stats | \
	    timeout 10 $(D)/inspect/inspect /dev/stdin --conversations | cmp - $(D)/live.jsonl
	$(C) --offline $(SRC)/loopback.pcap 58322 2 2 </dev/null 2>$(D)/limited-stats | timeout 10 $(D)/inspect/inspect /dev/stdin udp.dst_port >$(D)/packets.jsonl
	grep -Fq '"examined":3,"written":2' $(D)/limited-stats
	jq -e '.stop=="packet_limit" and .rejected==1' $(D)/limited-stats
	test "$$(wc -l <$(D)/packets.jsonl)" = 2
	grep -Fq '"value":"58322"' $(D)/packets.jsonl
	$(C) --offline tests/replay/dns.pcap 53 10 1 </dev/null >$(D)/empty.pcap 2>$(D)/empty-stats
	test "$$(wc -c <$(D)/empty.pcap)" = 24
	for port in '1 or ip' 0 65536 010; do \
	  rc=0; $(C) --offline $(SRC)/loopback.pcap "$$port" 1 1 </dev/null >$(D)/bad 2>/dev/null || rc=$$?; \
	  test $$rc = 2 && test ! -s $(D)/bad || exit 1; \
	done
	rc=0; $(C) --offline tools/inspect/fixtures/tcp.pcap 58322 2 1 </dev/null >$(D)/bad 2>/dev/null || rc=$$?; test $$rc = 5
	rc=0; $(C) --offline $(SRC)/loopback.pcap 58322 2 1 </dev/null >/dev/full 2>$(D)/full || rc=$$?; test $$rc = 7
	head -1 $(D)/full | jq -e '.stop=="output_error" and .failed_packets==1 and .written==0'
	head -c -1 $(SRC)/loopback.pcap >$(D)/truncated.pcap
	rc=0; $(C) --offline $(D)/truncated.pcap 58322 10 1 </dev/null >$(D)/partial.pcap 2>$(D)/short || rc=$$?; test $$rc = 8
	head -1 $(D)/short | jq -e '.stop=="input_error" and .written==2 and .rejected==4'

	$(C) --offline $(SRC)/loopback.pcap 58322 10 2 --pcapng </dev/null >$(D)/selected.pcapng 2>$(D)/ng-stats
	for file in selected.pcap selected.pcapng; do \
	  timeout 10 tshark -n -r $(D)/$$file -T fields -e frame.number -e frame.time_epoch -e frame.len -e frame.cap_len >$(D)/$$file.tsv; \
	  timeout 10 tshark -n -r $(D)/$$file -x >$(D)/$$file.hex; \
	done
	cmp $(D)/selected.pcap.tsv $(D)/selected.pcapng.tsv
	cmp $(D)/selected.pcap.hex $(D)/selected.pcapng.hex
	timeout 10 $(D)/inspect/inspect $(D)/selected.pcapng --metadata | jq -es 'length==3 and .[1].resolution==6 and .[2].text=="offline"'
	rc=0; $(C) --offline $(SRC)/loopback.pcap 58322 10 2 --pcapng >/dev/full 2>$(D)/ng-full || rc=$$?; test $$rc = 7
	rc=0; $(C) --offline $(SRC)/loopback.pcap 58322 10 2 --pcapng extra >/dev/null 2>/dev/null || rc=$$?; test $$rc = 2
	cp $(SRC)/selected.pcap $(D)/bad-time.pcap
	printf '\100\102\017\000' | dd of=$(D)/bad-time.pcap bs=1 seek=28 conv=notrunc status=none
	rc=0; $(C) --offline $(D)/bad-time.pcap 58322 10 2 --pcapng >$(D)/ng-invalid 2>$(D)/ng-error || rc=$$?; test $$rc = 8
	head -1 $(D)/ng-error | jq -e '.stop=="input_error" and .written==0'

	# Opt-in --any-link with Raw IPv4 (DLT 228), SLL2 (DLT 276), Raw IP (DLT 101), and NULL (DLT 0), plus DLT 147 refusal.
	$(C) --offline tools/inspect/fixtures/tcp.pcap 80 10 2 --pcapng --any-link --filter "tcp" </dev/null >$(D)/raw-ipv4.pcapng 2>$(D)/raw-ipv4.stats
	jq -e '.stop=="eof" and .written>0 and .failed_packets==0' $(D)/raw-ipv4.stats
	timeout 10 $(D)/inspect/inspect $(D)/raw-ipv4.pcapng --metadata | jq -es 'any(.[]; .kind=="interface" and .link_type==228)'
	timeout 10 tshark -n -r tools/inspect/fixtures/tcp.pcap -T fields -e frame.len -e tcp.srcport -e tcp.dstport >$(D)/raw-ipv4-orig.tsv
	timeout 10 tshark -n -r $(D)/raw-ipv4.pcapng -T fields -e frame.len -e tcp.srcport -e tcp.dstport >$(D)/raw-ipv4-out.tsv
	cmp $(D)/raw-ipv4-orig.tsv $(D)/raw-ipv4-out.tsv
	python3 -c 'import struct, pathlib; \
	  ip_udp = bytes.fromhex("450000200001000040117c987f0000017f000001c000e3d2000c00006869210a"); \
	  def write_pcap(path, dlt, frame): \
	    hdr = struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, dlt); \
	    rec = struct.pack("<IIII", 1700000000, 1000, len(frame), len(frame)); \
	    pathlib.Path(path).write_bytes(hdr + rec + frame); \
	  write_pcap("$(D)/dlt0.pcap", 0, struct.pack("<I", 2) + ip_udp); \
	  write_pcap("$(D)/dlt101.pcap", 101, ip_udp); \
	  write_pcap("$(D)/dlt276.pcap", 276, struct.pack("!HIHBB", 0x0800, 1, 1, 0, 6) + b"\x00"*8 + ip_udp); \
	  write_pcap("$(D)/dlt147.pcap", 147, ip_udp)'
	for dlt in 0 101 276; do \
	  $(C) --offline $(D)/dlt$$dlt.pcap 58322 10 2 --pcapng --any-link --filter "udp and port 58322" </dev/null >$(D)/dlt$$dlt.out.pcapng 2>$(D)/dlt$$dlt.stats; \
	  jq -e '.stop=="eof" and .written==1' $(D)/dlt$$dlt.stats; \
	  timeout 10 $(D)/inspect/inspect $(D)/dlt$$dlt.out.pcapng --metadata | jq -es "any(.[]; .kind==\"interface\" and .link_type==$$dlt)"; \
	  timeout 10 tshark -n -r $(D)/dlt$$dlt.out.pcapng -T fields -e udp.dstport | cmp - <(printf '58322\n'); \
	done
	rc=0; $(C) --offline $(D)/dlt147.pcap 58322 10 2 --pcapng --any-link </dev/null >$(D)/bad-dlt 2>/dev/null || rc=$$?; test $$rc = 5

	# Validated --filter allowlist (positive TShark parity + injection refusals).
	$(C) --offline $(SRC)/loopback.pcap 58322 10 2 --pcapng --filter "ip and tcp and port 58322" </dev/null >$(D)/filtered-tcp.pcapng 2>$(D)/filtered-tcp.stats
	jq -e '.stop=="eof" and .written==1 and .rejected==6' $(D)/filtered-tcp.stats
	timeout 10 tshark -n -r $(D)/filtered-tcp.pcapng -T fields -e ip.proto -e tcp.dstport | cmp - <(printf '6\t58322\n')
	for expr in 'host example.com' 'tcp[13] == 2' 'port 80; id' 'ip host ::1' 'port 0'; do \
	  rc=0; $(C) --offline $(SRC)/loopback.pcap 58322 10 2 --filter "$$expr" </dev/null >$(D)/bad-filter 2>/dev/null || rc=$$?; \
	  test $$rc = 2 && test ! -s $(D)/bad-filter || exit 1; \
	done

	# Multi-interface --interfaces, --budget-packets, --budget-seconds, and --buffer-kib validation.
	for args in "tap0,tap1,tap0 192.0.2.1 443 2 1 --pcapng" "tap0,tap1,tap2 192.0.2.1 443 2 1" "tap0,lo,tap1 192.0.2.1 443 2 1 --pcapng" "t0,t1,t2,t3,t4,t5,t6,t7,t8 192.0.2.1 443 2 1 --pcapng"; do \
	  rc=0; $(C) --interfaces $$args </dev/null >$(D)/bad-multi 2>/dev/null || rc=$$?; \
	  test $$rc = 2 && test ! -s $(D)/bad-multi || exit 1; \
	done
	$(C) --offline $(SRC)/loopback.pcap 58322 10 2 --budget-packets 10000 --budget-seconds 3600 --buffer-kib 4096 </dev/null >$(D)/budget.pcap 2>$(D)/budget.stats
	cmp $(SRC)/selected.pcap $(D)/budget.pcap
	for badflag in "--budget-packets 0" "--budget-packets 10000001" "--budget-seconds 86401" "--buffer-kib 255" "--buffer-kib 65537"; do \
	  rc=0; $(C) --offline $(SRC)/loopback.pcap 58322 10 2 $$badflag </dev/null >$(D)/bad-budget 2>/dev/null || rc=$$?; \
	  test $$rc = 2 && test ! -s $(D)/bad-budget || exit 1; \
	done

	# Continuous live streaming pipeline: capture -> inspect /dev/stdin --stream (non-seekable pipe + ulimit -s 3072).
	$(C) --offline $(SRC)/loopback.pcap 58322 10 2 --pcapng </dev/null 2>$(D)/stream-cap.stats | \
	  bash -c 'ulimit -s 3072; exec timeout 10 $(D)/inspect/inspect /dev/stdin --stream --flush-every 2' >$(D)/stream.jsonl
	jq -es 'any(.[]; .kind=="flow_open") and any(.[]; .kind=="summary" and .reason=="checkpoint" and .packets==2) and (.[-1].kind=="summary" and .[-1].reason=="eof" and .[-1].packets==3 and .[-1].matched==3 and .[-1].flows>=1)' $(D)/stream.jsonl
	$(C) --offline $(SRC)/loopback.pcap 58322 10 2 </dev/null 2>$(D)/stream-f-cap.stats | \
	  timeout 10 $(D)/inspect/inspect /dev/stdin --stream --where "udp.dst_port == 58322" >$(D)/stream-filtered.jsonl
	jq -es '([.[] | select(.kind=="packet")] | length)==1 and (.[-1].kind=="summary" and .[-1].packets==3 and .[-1].matched==1)' $(D)/stream-filtered.jsonl
	rc=0; timeout 10 $(D)/inspect/inspect $(SRC)/loopback.pcap --stream --where "bad ===" </dev/null >/dev/null 2>/dev/null || rc=$$?; test $$rc = 2
	rc=0; timeout 10 $(D)/inspect/inspect $(D)/truncated.pcap --stream </dev/null >/dev/null 2>/dev/null || rc=$$?; test $$rc = 5
	rc=0; timeout 10 $(D)/inspect/inspect $(SRC)/loopback.pcap --stream </dev/null >/dev/full 2>/dev/null || rc=$$?; test $$rc = 6

build:
	mkdir -p $(D)
	timeout 120 $(OMEGA) --check --verify $(SRC)/build.omg </dev/null
	timeout 120 $(OMEGA) build --compare-tests --build-dir $(D) $(SRC)/build.omg </dev/null >$(D)/checks.log 2>&1 || { cat $(D)/checks.log; exit 1; }
	test "$$(grep -c 'passed on Psi interpreter, native; native/Psi comparison agrees' $(D)/checks.log)" = 12

# Only on an authorized isolated machine expected to deny capture.
denial: build
	rc=0; $(C) --loopback 58322 1 1 </dev/null >/dev/null 2>$(D)/denied || rc=$$?; test $$rc = 4
	grep -Fq 'permission denied for selected interface' $(D)/denied

# Optional offline contention experiment. A small Linux pipe fills while its
# reader pauses after the first header. No live device or remote peer.
.PHONY: pressure
pressure: build
	head -c 24 $(SRC)/selected.pcap >$(D)/pressure.pcap
	tail -c +25 $(SRC)/selected.pcap >$(D)/body
	@for n in {1..11}; do cat $(D)/body $(D)/body >$(D)/twice; mv $(D)/twice $(D)/body; done
	cat $(D)/body >>$(D)/pressure.pcap
	$(C) --offline $(D)/pressure.pcap 58322 4096 5 </dev/null 2>$(D)/pressure-stats | \
	  { head -c 24; sleep 0.2; cat; } >$(D)/delayed.pcap
	cat $(D)/pressure-stats
	jq -e '.stop=="packet_limit" and .written==4096 and .failed_packets==0 and .dumps_ge_10ms>0 and .longest_dump_ticks*100>=.ticks_per_second' $(D)/pressure-stats
	head -c "$$(wc -c <$(D)/delayed.pcap)" $(D)/pressure.pcap | cmp - $(D)/delayed.pcap

# Opt-in only. The child has its own user and network namespaces. Create no
# route out of it and enable only its loopback device.
.PHONY: isolated-ng
isolated-ng: build
	timeout 120 $(OMEGA) build --build-dir $(D)/inspect tools/inspect/build.omg </dev/null
	unshare --user --map-root-user --net bash -eu -c ' \
	  ip link set lo up; \
	  $(C) --loopback 42111 2 4 --pcapng </dev/null >$(D)/live.pcapng 2>$(D)/ls & reader=$$!; \
	  sleep .35; for i in {1..5}; do printf "udp-%s" "$$i" >/dev/udp/127.0.0.1/42111; sleep .04; done; wait $$reader; \
	  $(C) --loopback 42111 2 1 --pcapng </dev/null >$(D)/idle.pcapng 2>$(D)/idle'
	timeout 10 tshark -n -r $(D)/live.pcapng -T fields -e frame.interface_name -e udp.payload | cmp - <(printf 'lo\t7564702d31\nlo\t7564702d32\n')
	for file in live idle; do \
	  timeout 10 $(D)/inspect/inspect $(D)/$$file.pcapng --metadata | jq -r 'select(.kind=="interface_statistics") | [.received,.os_dropped,.delivered] | @tsv' >$(D)/$$file.tsv; \
	  timeout 10 tshark -n -X 'read_format:MIME Files Format' -r $(D)/$$file.pcapng -T fields \
	    -e pcapng.options.option.data.interface.received -e pcapng.options.option.data.interface.dropped_by_os \
	    -e pcapng.options.option.data.interface.delivered_to_user | diff -u $(D)/$$file.tsv -; \
	done
	jq -e '.stop=="packet_limit" and .written==2' $(D)/ls
	jq -e '.stop=="deadline" and .written==0' $(D)/idle
	jq -r '[.received,.dropped,.written] | @tsv' $(D)/ls | cmp - $(D)/live.tsv
	jq -r '[.received,.dropped,.written] | @tsv' $(D)/idle | cmp - $(D)/idle.tsv

.PHONY: isolated-device
isolated-device: build
	timeout 120 $(OMEGA) build --build-dir $(D)/inspect tools/inspect/build.omg </dev/null
	$(MAKE) -f tools/capture/isolated.mk
