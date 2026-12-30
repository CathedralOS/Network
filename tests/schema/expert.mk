# Run from Network after make inspect. Compare original frame numbers,
# wire fields, exact offsets, severity, counts and EOF with the JSON view.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
PROTOC ?= protoc
TYPE := cathedral.network.expert.v1.Report
DECODE := timeout 60 $(PROTOC) -Itools/inspect --decode=$(TYPE) expert.proto
INSPECT := timeout 120 build/inspect/inspect
D := build/expert-schema
TIME ?= /usr/bin/time

.PHONY: check scale
check:
	mkdir -p $(D)
	ulimit -s 3072
	gzip -dc tests/differential/stalled.pcap.gz >$(D)/stalled.pcap
	for capture in tests/differential/{mixed.pcap,dns-answers.pcap,icmp-quotes.pcap,links.pcapng} tools/inspect/fixtures/section-selection.pcapng tests/replay/dns.pcap $(D)/stalled.pcap; do
	  $(INSPECT) "$$capture" --expert --protobuf >$(D)/report.pb
	  $(DECODE) <$(D)/report.pb >$(D)/decoded
	  $(PROTOC) -Itools/inspect --encode=$(TYPE) expert.proto <$(D)/decoded | cmp - $(D)/report.pb
	  $(INSPECT) "$$capture" --expert | jq -r '
	    if .kind=="expert" then ["F",.packet,.section,.interface,.code,.name,.severity,(.field_id//"-"),(.field//"-"),(.value//"-"),.offset,.length,.file_offset]
	    elif .kind=="expert_count" then ["C",.code,.name,.severity,.count]
	    else ["S",.packets,.affected,.findings,.omitted,.notes,.warnings,.errors] end | @tsv' >$(D)/json.tsv
	  awk 'BEGIN {OFS="\t"}
	    /^observations / {id=field=value="-"}
	    /^  packet:/ {number=$$2}
	    /^    section:/ {section=$$2}
	    /^    interface_id:/ {iface=$$2}
	    /^    offset:/ {base=$$2}
	    /^    code:/ {code=$$2}
	    /^    severity:/ {severity=tolower($$2)}
	    /^      id:/ {id=$$2}
	    /^      name:/ {gsub(/"/,"",$$2); field=$$2}
	    /^      value:/ {value=$$2}
	    /^      offset:/ {start=$$2}
	    /^      length:/ {width=$$2}
	    /^    count:/ {count=$$2}
	    /^    name:/ {gsub(/"/,"",$$2);if(summary) print "C",code,$$2,severity,count;else print "F",number,section,iface,code,$$2,severity,id,field,value,start,width,start+base}
	    /^summary / {summary++}
	    /^  (packets|affected|findings|omitted|notes|warnings|errors):/ {values[$$1]=$$2}
	    /^  version:/ {print "S",values["packets:"],values["affected:"],values["findings:"],values["omitted:"],values["notes:"],values["warnings:"],values["errors:"];version=$$2}
	    END {exit (summary!=1 || version!=1)}' $(D)/decoded | diff -u $(D)/json.tsv -
	done
	$(INSPECT) tests/differential/mixed.pcap --expert --protobuf --where 'frame.number=13' | $(DECODE) >$(D)/selected
	test "$$(grep -c '^  packet: 13$$' $(D)/selected)" = 2
	grep -qx '  scanned: 15' $(D)/selected
	grep -qx '  packets: 1' $(D)/selected
	$(INSPECT) tests/differential/mixed.pcap --expert --protobuf --where 'frame.number>15' | $(DECODE) | grep -x '  packets: 0'
	head -c -1 $(D)/stalled.pcap >$(D)/cut
	rc=0; $(INSPECT) $(D)/cut --expert --protobuf >$(D)/incomplete || rc=$$?
	test $$rc = 5
	$(DECODE) <$(D)/incomplete >$(D)/partial
	! grep -q '^summary ' $(D)/partial

# Uses the same 1,015,808 records as the mixed selection benchmark.
scale:
	mkdir -p $(D)
	ulimit -s 3072
	timeout 120 $(TIME) -f '%e %U %S %M' -o $(D)/measurement build/inspect/inspect build/mixed.pcap --expert --protobuf --where 'frame.number<=31744' >$(D)/selected.pb
	$(DECODE) <$(D)/selected.pb >$(D)/sample
	grep -qx '  scanned: 1015808' $(D)/sample
	test "$$(grep -c '^  observations \|^observations ' $(D)/sample)" = "$$(awk '/^  findings:/{print $$2}' $(D)/sample)"
	cat $(D)/measurement
