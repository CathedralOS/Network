# Compare the complete public tree view after an independent decode.
# Run after make inspect. No display filters or network access required.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
PROTOC ?= protoc
TSHARK ?= tshark
TIME ?= /usr/bin/time
INSPECT := timeout 240 build/inspect/inspect
TYPE := cathedral.network.packets.v1.Report
DECODE := timeout 120 $(PROTOC) -Itools/inspect --decode=$(TYPE) packets.proto
D := build/tree-schema
.PHONY: check scale

check:
	mkdir -p $(D)
	ulimit -s 4096
	for capture in tests/replay/dns.pcap tests/differential/{mixed.pcap,links.pcapng,ipv6-options.pcap,dns-answers.pcap,ndp.pcap,quic.pcap} tools/segments/fixtures/{nano.pcap,clocks.pcapng} tools/inspect/fixtures/{application.pcap,section-selection.pcapng}; do
	  $(INSPECT) "$$capture" --tree --protobuf >$(D)/tree.pb
	  $(DECODE) <$(D)/tree.pb >$(D)/decoded
	  $(PROTOC) -Itools/inspect --encode=$(TYPE) packets.proto <$(D)/decoded | cmp - $(D)/tree.pb
	  $(INSPECT) "$$capture" --tree | jq -r '
	    (["P",.packet,.section,.interface,.link_type,.offset,.captured,.original,(.time.ticks // "-"),(.time.resolution // "-"),(.time.offset_seconds // "-"),.status,.dns_by_port],
	     (.layers[] | ["L",.name,.parent,.offset,.captured,.header,(.declared // "-"),.first_field,.field_count]),
	     (.fields[] | ["F",.id,.name,.offset,.length,.value])) | @tsv' >$(D)/json.tsv
	  awk 'BEGIN {OFS="\t"}
	    /^  number:/ {number=$$2}
	    /^    status:/ {if ($$2!="PACKET") exit 2}
	    /^    (section|interface_id|link_type|offset|captured|original|timestamp|resolution|offset_seconds|has_time|parent|header|declared|known|first_field|field_count|id|length|value):/ {values[$$1]=$$2}
	    /^  status:/ {status=tolower($$2); if(status!="ok") partial++}
	    /^  dns_by_port:/ {timed=values["has_time:"]=="true"; print "P",number,values["section:"],values["interface_id:"],values["link_type:"],values["offset:"],values["captured:"],values["original:"],timed?values["timestamp:"]:"-",timed?values["resolution:"]:"-",timed?values["offset_seconds:"]:"-",status,$$2; count++}
	    /^  layers/ {layer=1}
	    /^  fields/ {layer=0}
	    /^    name:/ {gsub(/"/,"",$$2); if(layer) print "L",$$2,values["parent:"],values["offset:"],values["captured:"],values["header:"],values["known:"]=="true"?values["declared:"]:"-",values["first_field:"],values["field_count:"];else print "F",values["id:"],$$2,values["offset:"],values["length:"],values["value:"]}
	    /^  scanned:|^  selected:/ {if ($$2!=count) exit 3}
	    /^  non_ok:/ {if ($$2!=partial+0) exit 4}
	    /^summary/ {summaries++}
	    END {if(summaries!=1 || !count) exit 5}' $(D)/decoded >$(D)/decoded.tsv
	  diff -u $(D)/json.tsv $(D)/decoded.tsv
	done
	$(INSPECT) /dev/stdin --tree --protobuf --where 'udp.src_port==53' <tests/replay/dns.pcap | $(DECODE) >$(D)/selected
	grep -q '^  number: 2$$' $(D)/selected
	grep -q '^  selected: 1$$' $(D)/selected
	grep -q '^  scanned: 2$$' $(D)/selected
	$(INSPECT) tests/replay/dns.pcap --tree --protobuf --where tcp | $(DECODE) >$(D)/empty
	grep -q '^  selected: 0$$' $(D)/empty
	! grep -q '^packets' $(D)/empty
	status=0
	head -c -1 tests/replay/dns.pcap | $(INSPECT) /dev/stdin --tree --protobuf >$(D)/broken 2>/dev/null || status=$$?
	test $$status = 5
	$(DECODE) <$(D)/broken >$(D)/prefix
	! grep -q '^summary' $(D)/prefix
	status=0
	$(INSPECT) tests/replay/dns.pcap --tree --protobuf --capacity 2 >$(D)/invalid 2>/dev/null || status=$$?
	test $$status = 2
	test ! -s $(D)/invalid

scale:
	mkdir -p $(D)
	timeout 180 omega build --build-dir build/benchmarks/capture tests/benchmarks/capture/build.omg </dev/null
	timeout 120 build/benchmarks/capture/capture_bench F </dev/null >$(D)/distinct.pcap
	ulimit -s 4096
	$(TIME) -f 'inspect %e s %M KiB' $(INSPECT) $(D)/distinct.pcap --tree --protobuf | wc -c
	$(INSPECT) $(D)/distinct.pcap --tree --protobuf --where 'tcp.src_port == 443 && tcp.dst_port <= 49663' >$(D)/selected.pb
	$(DECODE) <$(D)/selected.pb | awk '/^  number:/ {number=$$2} /^    value:/ {value=$$2} /^    name: "tcp.dst_port"/ {print number"\t"value}' >$(D)/rows
	timeout 120 $(TSHARK) -n -r $(D)/distinct.pcap -Y 'tcp.flags.ack==1 && tcp.dstport<=49663' -T fields -e frame.number -e tcp.dstport >$(D)/reference
	test "$$(wc -l <$(D)/rows)" = 8192
	cmp $(D)/reference $(D)/rows
