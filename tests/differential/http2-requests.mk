# Join independently decoded TShark request headers to response frames.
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
	dir=$(D)/http2-request-fields
	mkdir -p "$$dir"
	dynamic=tools/inspect/fixtures/http2.pcap
	gzip -dc tests/differential/http2-timing.pcap.gz >"$$dir/timing"
	columns=http2.streamid,http2.type,http2.request_in,http2.response.request_authority,http2.response.request_path
	for source in "$$dynamic" "$$dir/timing"; do
		timeout 10 $(TSHARK) -n -2 -r "$$source" -d tcp.port==38082,http2 -Y http2 -T json --no-duplicate-keys >"$$dir/decoded"
		jq -r -f tests/differential/http2-requests.jq "$$dir/decoded" >"$$dir/reference"
		if test "$$source" = "$$dynamic"; then
			test "$$(wc -l <"$$dir/reference")" = 4
			# The second authority is an indexed dynamic table entry.
			jq -e 'any(.. | objects; .["http2.headers.authority"]=="127.0.0.1:38082" and .["http2.header.index"]=="64")' "$$dir/decoded"
		else
			test "$$(wc -l <"$$dir/reference")" = 7
			# A HEADERS on packet 18 only completes on CONTINUATION
			# packet 20. A client reset still identifies stream 1.
			grep -Fxq $$'24\t5\t1\t18\tlocal\t/a' "$$dir/reference"
			grep -Fxq $$'26\t1\t3\t14\tlocal\t/a' "$$dir/reference"
		fi
		for mode in '--decode http2 38082' '--follow 1 --large --decode http2'; do
			timeout 10 $(INSPECT) "$$source" $$mode --tsv "$$columns" --where 'http2.request_in && !http2.headers.authority && !http2.headers.path' |
				tail -n+2 | diff -u "$$dir/reference" -
		done
	done
	timeout 10 $(INSPECT) "$$dir/timing" --decode http2 38082 --where 'http2.response.request_authority=LOCAL && http2.response.request_path=/a && http2.complete=true' |
		jq -es 'length==2 and .[0]["http2.streamid"]==5 and .[0]["http2.request_in"]==18 and .[0].packet==24 and (tostring|test("local|/a|request_authority|request_path")|not)'
	timeout 10 $(INSPECT) "$$dir/timing" --decode http2 38082 --latency --where 'http2.response.request_path endswith "/b"' |
		jq -es '.[-2].samples==1 and .[-2].p50.low_packet==24 and .[-1].selected==3'
	timeout 10 $(EDITCAP) "$$dir/timing" "$$dir/gap" 16
	timeout 10 $(INSPECT) "$$dir/gap" --decode http2 38082 --where 'http2.history_lost && !http2.response.request_authority' |
		jq -es 'length>1 and .[-1].omitted_responses==0 and .[-1].gap==1'

	# Reuse stream IDs across connections, all with their own dynamic
	# tables. The final split request follows a full pending table.
	LC_ALL=C awk -f tests/differential/stream-records.awk -f tests/differential/http2-requests.awk >"$$dir/overflow"
	timeout 10 $(INSPECT) "$$dir/overflow" --decode http2 38080 --where http2.request_in |
		jq -es '.[-1].selected==133 and .[-1].requests==133 and .[-1].pending==0 and .[-1].header_errors==0 and (.[-1]|has("request_text_limits")|not)'
	status=0
	timeout 10 $(INSPECT) "$$dir/overflow" --decode http2 38080 --tsv "$$columns" --where http2.request_in >"$$dir/selected" || status=$$?
	test "$$status" = 4
	# Three short links and 128 shared links, then HEADERS completed by
	# packet 14, CONTINUATION by 15, and a matching response at 16.
	awk -F '\t' 'NR>1{
		flow=($$1==16 ? 1 : 13-$$1)
		if ($$5!="peer" flow ".test" || $$6!="/flow/" flow) exit 1
		if ($$1==16 && ($$4!=14 || $$2!=89)) exit 1
		if ($$1!=16 && $$4!=3*flow) exit 1
		if ($$1==10 && $$2==87) exit 1
	} END{if(NR!=133 || $$1!=16) exit 1}' "$$dir/selected"
	status=0
	timeout 10 $(INSPECT) "$$dir/overflow" --decode http2 38080 --where 'http2.request_in && !http2.response.request_path' >"$$dir/uncertain" || status=$$?
	test "$$status" = 4
	jq -es 'length==1 and .[0].selected==0 and .[0].request_text_limits==1 and .[0].omitted_responses==1 and .[0].header_limits==0 and .[0].stream_limits==0' "$$dir/uncertain"
