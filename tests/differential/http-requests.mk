# Join response rows to the exact request, including pipelining and
# informationals. Only opted-in TSV columns may expose captured text.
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
	dir=$(D)/http-request-fields
	mkdir -p "$$dir"
	src=tools/inspect/fixtures/objects.pcap
	columns=http.response.code,http.response.request_host,http.response.request_path,http.request_in
	# Join TShark's Host and request URI via its independently identified
	# request frames. The fixture has neither URI queries nor fragments.
	timeout 10 $(TSHARK) -n -2 -r "$$src" -d tcp.port==38080,http -Y http -T fields -e frame.number -e http.request.method -e http.host -e http.request.uri -e http.response.code -e http.request_in |
		awk -F '\t' 'BEGIN{OFS="\t"} $$2!=""{host[$$1]=$$3;path[$$1]=$$4} $$5!=""{print $$1,$$5,host[$$6],path[$$6],$$6}' >"$$dir/reference"
	test "$$(wc -l <"$$dir/reference")" = 2
	for mode in '--decode http 38080' '--follow 1 --large --decode http'; do
		timeout 10 $(INSPECT) "$$src" $$mode --tsv "$$columns" --where http.response | tail -n+2 | diff -u "$$dir/reference" -
		timeout 10 $(INSPECT) "$$src" $$mode --where 'http.response.request_host endswith ":38080" && http.response.request_path contains "art" && http.response.code=200' |
			jq -es 'length==2 and .[0].packet==11 and .[0]["http.request_in"]==8 and .[1].selected==1 and (tostring|test("127.0.0.1|/part|request_host|request_path")|not)'
	done
	timeout 10 $(INSPECT) "$$src" --decode http 38080 --latency --where 'http.response.request_path=/part' |
		jq -es '.[-2].samples==1 and .[-2].p50.low=="0.046356000" and .[-2].p50.low_packet==11'
	timeout 10 $(EDITCAP) -F pcap -r "$$src" "$$dir/part" 8 10-11
	timeout 10 $(INSPECT) "$$src" --decode http 38080 --capture-exchanges --where 'http.response.request_path=/part' | cmp - "$$dir/part"
	for mode in '--values http.response.request_host' '--latency --by http.response.request_host' '--interval 1 --sum http.response.request_path'; do
		status=0
		timeout 10 $(INSPECT) "$$src" --decode http 38080 $$mode >"$$dir/rejected" 2>/dev/null || status=$$?
		test "$$status" = 2 && test ! -s "$$dir/rejected" || exit 1
	done
	timeout 10 $(INSPECT) tools/inspect/fixtures/application.pcap --decode http 80 --tsv "http.host,http.request.uri.path,$$columns" |
		tail -n+2 | cmp - <(printf '5\texample.test\t/chat\t\t\t\t\n6\t\t\t101\texample.test\t/chat\t5\n')
	for scenario in pipeline duplicate overflow discard closed; do
		LC_ALL=C awk -v scenario="$$scenario" -f tests/differential/stream-records.awk -f tests/differential/http-requests.awk >"$$dir/$$scenario"
	done
	# Two requests complete in packet 3. The 103 holds its slot through
	# the 200. A later 100 arrives before completion of the POST body.
	printf '4\t103\tEcho.TEST\t/A\t3\n4\t200\tEcho.TEST\t/A\t3\n4\t404\tother.test\t/b\t3\n6\t100\t\t\t\n8\t200\tupload.test\t/upload\t7\n' >"$$dir/expected"
	for mode in '--decode http 38080' '--follow 1 --large --decode http'; do
		timeout 10 $(INSPECT) "$$dir/pipeline" $$mode --tsv "$$columns" --where http.response | tail -n+2 | diff -u "$$dir/expected" -
	done
	timeout 10 $(INSPECT) "$$dir/pipeline" --decode http 38080 --where 'http.response.request_host=echo.test && http.response.request_path!=/a && !http.host' |
		jq -es 'length==3 and .[0]["http.response.code"]==103 and .[1]["http.response.code"]==200 and (tostring|test("secret|fragment|/A|Echo.TEST")|not)'
	timeout 10 $(INSPECT) "$$dir/duplicate" --decode http 38080 --where http.response.request_host | jq -es 'length==1 and .[0].invalid==1 and .[0].selected==0'
	timeout 10 $(INSPECT) "$$dir/discard" --decode http 38080 --where http.response.request_path | jq -es 'length==2 and .[0].packet==520 and .[1].request_text_limits==0'
	# An already closed server cannot reply. A late request following
	# its FIN should not compete with the other 128 live connections.
	timeout 10 $(INSPECT) "$$dir/closed" --decode http 38080 --where http.response.request_path | jq -es 'length==130 and .[-1].request_text_limits==0'
	timeout 10 $(INSPECT) "$$dir/overflow" --decode http 38080 --where http.response | jq -es '.[-1].selected==130 and (.[-1]|has("request_text_limits")|not)'
	# The 129th outstanding request cannot displace earlier ones. Once
	# responses arrive the 130th request can use a released slot.
	for expression in 'http.response.request_path' 'http.response && !http.response.request_path'; do
		status=0
		timeout 10 $(INSPECT) "$$dir/overflow" --decode http 38080 --where "$$expression" >"$$dir/limited" || status=$$?
		test "$$status" = 4
		jq -es '.[-1].request_text_limits==1 and .[-1].omitted_responses==1' "$$dir/limited"
		if test "$$expression" = http.response.request_path; then
			jq -es 'length==130 and .[0].packet==388 and .[127].packet==515 and .[128].packet==520' "$$dir/limited"
		else
			jq -es 'length==1 and .[0].selected==0' "$$dir/limited"
		fi
	done
	status=0
	timeout 10 $(INSPECT) "$$dir/overflow" --decode http 38080 --capture-exchanges --where http.response.request_path >"$$dir/limited.pcap" || status=$$?
	test "$$status" = 4
	test ! -s "$$dir/limited.pcap"
