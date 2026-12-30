# Link a request method and the final HTTP/2 response through DATA
# or cancellation. Do not disclose paths when only predicates use them.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
D ?= build/differential
INSPECT ?= build/inspect/inspect
TSHARK ?= tshark

.PHONY: check
check:
	ulimit -s 4096
	dir=$(D)/http2-transfer-fields
	mkdir -p "$$dir"
	LC_ALL=C awk -v scenario=methods -f tests/differential/stream-records.awk -f tests/differential/http2-requests.awk >"$$dir/methods"
	timeout 10 $(TSHARK) -n -2 -r "$$dir/methods" -d tcp.port==38080,http2 -Y http2 -T json --no-duplicate-keys |
		jq -r -f tests/differential/http2-transfers.jq >"$$dir/reference"
	test "$$(wc -l <"$$dir/reference")" = 6
	grep -Fxq $$'4\t1\t1\t103\tGET\t' "$$dir/reference"
	grep -Fxq $$'6\t3\t3\t\tPOST\t' "$$dir/reference"
	grep -Fxq $$'6\t1\t0\t\tGET\t404' "$$dir/reference"
	grep -Fxq $$'7\t5\t3\t\tPUT\t200' "$$dir/reference"
	columns=http2.streamid,http2.type,http2.headers.status,http2.response.request_method,http2.response.status
	for mode in '--decode http2 38080' '--follow 1 --large --decode http2'; do
		timeout 10 $(INSPECT) "$$dir/methods" $$mode --tsv "$$columns" --where http2.request_in |
			tail -n+2 | diff -u "$$dir/reference" -
		timeout 10 $(INSPECT) "$$dir/methods" $$mode --where 'http2.complete=true && http2.response.request_method=GET && http2.response.status>=400 && http2.response.request_path=/missing' |
			jq -es 'length==2 and .[0].packet==6 and .[0]["http2.response.request_method"]=="GET" and .[0]["http2.response.status"]==404 and (.[0]|has("http2.headers.status")|not) and (tostring|test("service.test|missing|secret|key=")|not)'
	done
	timeout 10 $(INSPECT) "$$dir/methods" --decode http2 38080 --values http2.response.request_method --where http2.request_in |
		jq -es '([.[]|select(.symbol)|[.symbol,.rows]]|sort)==[["GET",3],["POST",1],["PUT",2]]'
	timeout 10 $(INSPECT) "$$dir/methods" --decode http2 38080 --where 'http2.reset=true && http2.response.request_method in {PUT,POST} && !http2.response.status' |
		jq -es 'length==2 and .[0].packet==6 and .[0]["http2.response.request_method"]=="POST"'
	timeout 10 $(INSPECT) "$$dir/methods" --decode http2 38080 --where 'http2.response.request_path contains "secret"' |
		jq -es 'length==1 and .[0].selected==0'
	timeout 10 $(INSPECT) "$$dir/methods" --decode http2 38080 |
		jq -es '(tostring|test("service.test|missing|secret|key=")|not)'
	# Also verify query redaction before predicate use on HTTP/1.
	LC_ALL=C awk -v scenario=pipeline -f tests/differential/stream-records.awk -f tests/differential/http-requests.awk >"$$dir/pipeline"
	timeout 10 $(INSPECT) "$$dir/pipeline" --decode http 38080 --where 'http.response.request_path contains "secret" || http.request.uri.path contains "secret"' |
		jq -es 'length==1 and .[0].selected==0'
	gzip -dc tests/differential/http2-timing.pcap.gz >"$$dir/timing"
	timeout 10 $(INSPECT) "$$dir/timing" --decode http2 38082 --tsv http2.streamid,http2.response.request_method,http2.response.status --where 'http2.complete=true && http2.headers.trailer=true' |
		tail -n+2 | cmp - <(printf '24\t3\tGET\t200\n24\t5\tGET\t200\n')
	timeout 10 $(INSPECT) "$$dir/methods" --decode http2 38080 --interval 1 --sum http2.data.length --where 'http2.response.status>=400 && http2.response.request_method=GET' |
		jq -es '.[-2].kind=="event_interval_summary" and .[-2].events==2 and .[-2].measures[0].sum=="7"'
	timeout 10 $(INSPECT) "$$dir/methods" --decode http2 38080 --latency --by http2.response.request_method |
		jq -es '([.[] | select(.kind=="latency_group") | [.value,.samples,.low_packet]] | sort)==[["1",1,5],["6",1,5]]'
	timeout 10 $(INSPECT) --filters |
		jq -es 'any(.name=="http2.response.request_method" and .type=="method" and .values and (.symbols|index("PUT"))) and any(.name=="http2.response.status" and .type=="unsigned" and .scope=="http2")'
