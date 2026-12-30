# Byte-verified retransmissions in capture-order application profiles.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
D ?= build/differential
INSPECT ?= build/inspect/inspect
TSHARK ?= tshark
EDITCAP ?= editcap

.PHONY: check
check:
	ulimit -s 4096
	dir=$(D)/repeated
	mkdir -p "$$dir"
	src=tools/inspect/fixtures/objects.pcap
	timeout 10 $(EDITCAP) -F pcap -r "$$src" "$$dir/pre" 1-9
	timeout 10 $(EDITCAP) -F pcap -r "$$src" "$$dir/full" 10
	timeout 10 $(EDITCAP) -F pcap -r "$$src" "$$dir/post" 11-16
	# Shorten an offline copy to the first 256 TCP bytes. Adjust the
	# original length and IPv4 length. Do not repair checksums.
	timeout 10 $(EDITCAP) -s 322 -F pcap -r "$$src" "$$dir/prefix" 10
	printf '\102\001\000\000' | dd of="$$dir/prefix" bs=1 seek=36 conv=notrunc status=none
	printf '\001\064' | dd of="$$dir/prefix" bs=1 seek=56 conv=notrunc status=none
	cp "$$dir/prefix" "$$dir/changed"
	printf Y | dd of="$$dir/changed" bs=1 seek=106 conv=notrunc status=none
	assemble() {
	    target=$$1
	    shift
	    { cat "$$dir/pre"; for piece in "$$@" post; do tail -c+25 "$$dir/$$piece"; done; } >"$$dir/$$target"
	    timeout 10 $(INSPECT) "$$dir/$$target" --decode http 38080 >"$$dir/$$target.json"
	}
	assemble repeated prefix prefix full
	assemble partial prefix full
	assemble conflicting prefix changed full
	assemble wide full full
	cp "$$dir/full" "$$dir/bad-start"
	printf Y | dd of="$$dir/bad-start" bs=1 seek=106 conv=notrunc status=none
	assemble damaged full bad-start
	# Original HTTP observations and payload lengths survive retransmission.
	timeout 10 $(INSPECT) "$$src" --decode http 38080 >"$$dir/original.json"
	completed() { jq -c 'select(."http.response"==1) | [."http.response.code",."http.body_length",."http.request_in"]' "$$1"; }
	completed "$$dir/original.json" >"$$dir/reference"
	test "$$(wc -l <"$$dir/reference")" = 2
	for sample in repeated partial wide; do
	    completed "$$dir/$$sample.json" | cmp - "$$dir/reference"
	done
	jq -se '.[-1] | .overlap==0 and .duplicate_segments==1 and .overlapping_prefixes==1 and .verified_repeat_bytes==512' "$$dir/repeated.json"
	jq -se '.[-1] | .overlap==0 and .duplicate_segments==0 and .overlapping_prefixes==1 and .verified_repeat_bytes==256' "$$dir/partial.json"
	jq -se '.[-1] | .overlap==1 and .conflicting_repeats==1 and .verified_repeat_bytes==0 and .responses==1' "$$dir/conflicting.json"
	jq -se '.[-1] | .overlap==0 and .duplicate_segments==1 and .verified_repeat_bytes==8421' "$$dir/wide.json"
	jq -se '.[-1] | .overlap==1 and .conflicting_repeats==1 and .verified_repeat_bytes==0 and .responses==1' "$$dir/damaged.json"
	for sample in repeated conflicting wide damaged; do
	    timeout 10 $(TSHARK) -n -2 -r "$$dir/$$sample" -Y tcp.analysis.retransmission -T fields -e frame.number | cmp - <(echo 11)
	done
	# Whole exchanges preserve the repeated capture records as they arrived.
	timeout 10 $(INSPECT) "$$dir/repeated" --decode http 38080 --capture-exchanges --where 'http.body_length=8198' >"$$dir/export"
	timeout 10 $(EDITCAP) -F pcap -r "$$dir/repeated" "$$dir/expected" 8 10-13
	cmp "$$dir/expected" "$$dir/export"
	for sample in conflicting damaged; do
	    status=0
	    timeout 10 $(INSPECT) "$$dir/$$sample" --decode http 38080 --capture-exchanges --where 'frame.number=8' >"$$dir/refused" 2>/dev/null || status=$$?
	    test "$$status" = 10
	    test ! -s "$$dir/refused"
	done
	# Exact coverage through two segments and the latest 4 KiB.
	# A 31st unrelated payload evicts the first segment. A mismatch
	# in the visible suffix must remain a conflict even after eviction.
	for case_name in 30/none 30/old 31/none 31/tail 32/tail; do
	    pressure=$${case_name%/*}
	    damage=$${case_name#*/}
	    input="$$dir/pressure-$$pressure-$$damage"
	    LC_ALL=C awk -v pressure="$$pressure" -v damage="$$damage" -f tests/differential/stream-records.awk -f tests/differential/large-repeats.awk >"$$input"
	    timeout 10 $(INSPECT) "$$input" --decode web 38080 --transfers >"$$input.json"
	    if test "$$case_name" = 30/none; then
	        jq -se '.[-1] | .transfers==1 and .overlap==0 and .overlapping_prefixes==1 and .verified_repeat_bytes==5041' "$$input.json"
	        timeout 10 $(INSPECT) "$$input" --decode web 38080 --object --where 'flow.first=1' | cmp - <(printf '%8192s' '' | tr ' ' x)
	    elif test "$$case_name" = 31/none; then
	        jq -se '.[-1] | .transfers==0 and .overlap==1 and .unverified_repeats==1 and .verified_repeat_bytes==0' "$$input.json"
	    else
	        jq -se '.[-1] | .transfers==0 and .overlap==1 and .conflicting_repeats==1 and .verified_repeat_bytes==0' "$$input.json"
	    fi
	done
	# Repeat one byte of a DNS length prefix and one complete TLS
	# ClientHello record. Both profiles must keep the same events.
	duplicate_record() {
	    timeout 10 $(EDITCAP) -F pcap -r "$$1" "$$dir/pre" "1-$$2"
	    timeout 10 $(EDITCAP) -F pcap -r "$$1" "$$dir/post" "$$2-99999"
	    { cat "$$dir/pre"; tail -c+25 "$$dir/post"; } >"$$dir/extra"
	}
	duplicate_record tests/differential/tcp-dns.pcap 3
	timeout 10 $(INSPECT) "$$dir/extra" --decode dns 53 |
	  jq -se 'length==5 and .[-1].duplicate_segments==1 and .[-1].verified_repeat_bytes==1 and .[-1].matched==2 and .[-1].overlap==0'
	timeout 10 $(INSPECT) "$$dir/extra" --decode dns 53 --capture-exchanges --where 'dns.id=45057' >"$$dir/exchange"
	timeout 10 $(EDITCAP) -F pcap -r "$$dir/extra" "$$dir/expected" 3-7
	cmp "$$dir/exchange" "$$dir/expected"
	duplicate_record tools/inspect/fixtures/hello.pcap 4
	timeout 10 $(INSPECT) "$$dir/extra" --decode tls 38443 |
	  jq -se '.[-1] | .duplicate_segments==1 and .verified_repeat_bytes==298 and .overlap==0'
	timeout 10 $(INSPECT) "$$dir/extra" --decode tls 38443 --tsv tcp.stream,tls.record.length |
	  cut -f2- >"$$dir/records"
	timeout 10 $(INSPECT) tools/inspect/fixtures/hello.pcap --decode tls 38443 --tsv tcp.stream,tls.record.length |
	  cut -f2- | cmp - "$$dir/records"

# Run with the isolated guest PUT recordings.
UPLOAD ?= examples/resources/upload
.PHONY: guest
guest:
	ulimit -s 4096
	dir=$(D)/repeated-guest
	mkdir -p "$$dir"
	for family in 4 6; do
	    gzip -dc "$(UPLOAD)/retry-$$family.pcap.gz" >"$$dir/input"
	    timeout 15 $(TSHARK) -n -2 -r "$$dir/input" -d tcp.port==18184,http -Y 'tcp.port==18184' -T fields \
	      -e frame.number -e tcp.stream -e tcp.srcport -e tcp.len -e tcp.analysis.retransmission \
	      -e http.request.method -e http.response.code -e http.content_length >"$$dir/peer"
	    awk -F '\t' 'BEGIN {OFS="\t"} $$6!="" || $$7!="" {print $$1,$$2,$$6,$$7,$$8}' "$$dir/peer" >"$$dir/requests"
	    timeout 10 $(INSPECT) "$$dir/input" --decode http 18184 --tsv tcp.stream,http.request.method,http.response.code,http.content_length |
	      tail -n+2 | diff -u "$$dir/requests" -
	    awk -F '\t' '$$4>0 && $$5==1 {count++; total+=$$4} END {print count,total}' "$$dir/peer" >"$$dir/bytes"
	    timeout 10 $(INSPECT) "$$dir/input" --decode http 18184 |
	      jq -sre '.[-1] | select(.requests==3 and .responses==3 and .overlap==0 and .unpaired==0 and .duplicate_segments>0) |
	        "\(.duplicate_segments) \(.verified_repeat_bytes)"' | diff -u "$$dir/bytes" -
	    # Original client payload records through the first PUT, then
	    # responder payload through 201. Keep even the repeated segment.
	    mapfile -t packets < <(awk -F '\t' '
	      NR==FNR { if ($$6=="PUT" && $$8==8192) {stream=$$2; last=$$1} next }
	      $$2==stream && $$4>0 {
	        if ($$3!=18184 && $$1<=last) print $$1
	        if ($$3==18184 && $$1>last) print $$1
	        if ($$7==201) exit
	      }' "$$dir/peer" "$$dir/peer")
	    test "$${#packets[@]}" -ge 3
	    timeout 10 $(EDITCAP) -F pcap -r "$$dir/input" "$$dir/expected" "$${packets[@]}"
	    timeout 10 $(INSPECT) "$$dir/input" --decode http 18184 --capture-exchanges --where 'http.request.method=PUT' |
	      cmp - "$$dir/expected"
	done
