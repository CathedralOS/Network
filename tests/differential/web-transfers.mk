# Run after web-mixed.mk prepares the two sections and split prefaces.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
INSPECT ?= build/inspect/inspect
TSHARK ?= tshark
DIR ?= build/differential/web-profile
.PHONY: check
check:
	ulimit -s 4096
	dir=$(DIR)
	timeout 10 $(INSPECT) --filters |
		jq -es '([.[] | select(.mode=="--transfers")] | length==8 and all(.scope=="web" and .tsv)) and
			any(.[]; .name=="web.transfer_time" and .type=="duration_seconds" and .values==false and .mode=="--transfers")'
	timeout 10 $(TSHARK) -n -2 -r "$$dir/mixed" -d tcp.port==38080,http -o http.desegment_body:FALSE \
		-Y 'http.response.code && tcp.srcport==38080' -T fields -e frame.number -e http.request_in >"$$dir/header-packets"
	timeout 10 $(TSHARK) -n -2 -r "$$dir/mixed" -d tcp.port==38080,http -d tcp.port==38084,http2 -T fields \
		-e frame.number -e frame.time_epoch -e tcp.srcport -e http.request_in -e http.response.code -e http.file_data \
		-e http2.type -e http2.streamid -e http2.length -e http2.flags.end_stream -e http2.headers.status -e http2.request_in |
		LC_ALL=C awk -f tests/differential/web-transfers.awk "$$dir/header-packets" - >"$$dir/transfers"
	test "$$(wc -l <"$$dir/transfers")" = 6
	columns=web.version,web.request_in,web.request.headers_in,web.response.headers_in,web.response.status,web.response.body_length,web.headers_time_ticks,web.transfer_time_ticks
	scan=(timeout 10 $(INSPECT) "$$dir/mixed" --decode web 38080,38084)
	"$${scan[@]}" --transfers --tsv "$$columns" | tail -n+2 | diff -u "$$dir/transfers" -
	"$${scan[@]}" --latency --by web.response.status |
		jq -es --rawfile reference "$$dir/transfers" '
			($$reference|split("\n")|map(select(length>0)|split("\t")|map(tonumber))|sort_by(.[8])) as $$ordered |
			(map(select(.kind=="latency_summary"))|first) as $$summary |
			($$ordered|map(select(.[5]==200)|.[8])) as $$ok |
			$$summary.field=="web.transfer_time" and $$summary.samples==6 and $$summary.missing==0 and
			all([50,95,99][]; . as $$percent | (($$percent * 6 / 100) | ceil) as $$rank |
				$$summary["p\($$percent)"] as $$measured | $$ordered[$$rank-1] as $$sample |
				$$measured.rank==$$rank and $$measured.low_packet==$$sample[0] and $$measured.high_packet==$$sample[0] and
				($$measured.low|tonumber)==($$sample[8]/1000000) and $$measured.low==$$measured.high) and
			any(.[]; .kind=="latency_group" and .value=="200" and .samples==5 and
				(.mean|gsub("[.]";"")|tonumber)==(($$ok|add)*1000/($$ok|length))) and
			.[-1].transfers==6 and .[-1].pending==0'
	"$${scan[@]}" --transfers --where 'web.response.request_path=/replace && web.transfer_time>0.01 && web.headers_time<0.001' |
		jq -es 'length==2 and .[0].packet==52 and .[0]["web.response.request_method"]=="PUT" and
			.[0]["web.response.body_length"]==49301 and (tostring|test("/replace|127.0.0.1|fixture=")|not)'
	"$${scan[@]}" --transfers --interval 1 --sum web.response.body_length |
		jq -es '.[-2].events==6 and .[-2].measures[0].sum=="81862"'
	"$${scan[@]}" --transfers --capture-exchanges --where 'web.response.body_length>=8198 && web.transfer_time>=0.01' |
		cmp - <("$${scan[@]}" --capture-exchanges --where 'web.response.request_path=/part || web.response.request_path=/replace')
	# A single packet completes two concurrent streams with trailers.
	# The reset on stream 1 creates no transfer.
	gzip -dc tests/differential/http2-timing.pcap.gz >"$$dir/timing"
	timeout 10 $(INSPECT) "$$dir/timing" --decode web 38082 --transfers \
		--tsv web.request_in,web.response.headers_in,web.response.status,web.response.body_length,web.response.request_path,web.transfer_time_ticks |
		tail -n+2 | cmp - <(printf '24\t16\t24\t200\t4\t/b\t251\n24\t18\t24\t200\t5\t/a\t241\n')
	timeout 10 $(INSPECT) "$$dir/timing" --decode web 38082 --transfers --latency |
		jq -es '.[-2].samples==2 and .[-1].stream_resets==1 and .[-1].transfers==2'
	# Split POST and 100 Continue, then another completed response with
	# a backwards completion timestamp. Keep the valid header delta.
	LC_ALL=C awk -f tests/differential/stream-records.awk -f tests/differential/web-split.awk >"$$dir/split"
	timeout 10 $(INSPECT) "$$dir/split" --decode web 38080 --transfers |
		jq -es 'length==3 and .[0].packet==8 and .[0]["web.request.headers_in"]==4 and .[0]["web.request_in"]==6 and
			.[0]["web.response.headers_in"]==7 and .[0]["web.headers_time_ticks"]==3 and .[0]["web.transfer_time_ticks"]==4 and
			.[1]["web.headers_time_ticks"]==1 and .[1]["web.time_reversed"]==1 and (.[1]|has("web.transfer_time")|not) and
			.[-1].responses==3 and .[-1].transfers==2'
	timeout 10 $(INSPECT) "$$dir/split" --decode web 38080 --latency |
		jq -es '.[-2].samples==1 and .[-2].missing==1 and .[-2].p50.low_packet==8'
