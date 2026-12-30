# Compare a single capture-wide report with TShark's independent
# request and status fields for both cleartext HTTP versions.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
INSPECT ?= build/inspect/inspect
TSHARK ?= tshark
EDITCAP ?= editcap
D ?= build/differential
.PHONY: check
check:
	ulimit -s 4096
	dir=$(D)/web-profile
	mkdir -p "$$dir"
	gzip -dc tests/differential/http2-upload.pcap.gz >"$$dir/uploads"
	timeout 10 $(EDITCAP) -F pcapng tools/inspect/fixtures/objects.pcap "$$dir/http"
	timeout 10 $(EDITCAP) -F pcapng "$$dir/uploads" "$$dir/http2"
	cat "$$dir/http" "$$dir/http2" >"$$dir/mixed"
	timeout 15 $(TSHARK) -n -2 -r "$$dir/mixed" -d tcp.port==38080,http -d tcp.port==38084,http2 \
		-Y 'http || http2' -T fields -E occurrence=l -e frame.number \
		-e http.request.method -e http.request.uri -e http.host -e http.response.code -e http.request_in \
		-e http2.headers.method -e http2.headers.path -e http2.headers.authority -e http2.headers.status -e http2.request_in |
		awk -F '\t' 'BEGIN{OFS="\t"}
		$$2!="" || $$7!="" {
			version=($$2!="" ? 1 : 2)
			method[$$1]=(version==1 ? $$2 : $$7)
			authority[$$1]=(version==1 ? $$4 : $$9)
			path[$$1]=(version==1 ? $$3 : $$8)
			sub(/[?#].*/, "", path[$$1])
			print $$1,version,method[$$1],authority[$$1],path[$$1],"","","","",""
		}
		$$5!="" || $$10!="" {
			version=($$5!="" ? 1 : 2)
			status=(version==1 ? $$5 : $$10)
			request=(version==1 ? $$6 : $$11)
			print $$1,version,"","","",status,method[request],authority[request],path[request],request
		}' >"$$dir/reference"
	test "$$(wc -l <"$$dir/reference")" = 12
	columns=web.version,web.request.method,web.request.authority,web.request.path,web.response.status,web.response.request_method,web.response.request_authority,web.response.request_path,web.request_in
	for ports in 38080,38084 38084,38080; do
		timeout 10 $(INSPECT) "$$dir/mixed" --decode web "$$ports" --tsv "$$columns" |
			tail -n+2 | diff -u "$$dir/reference" -
	done
	decode=(timeout 10 $(INSPECT) "$$dir/mixed" --decode web 38080,38084)
	"$${decode[@]}" --where 'web.response.status=200 && web.response.request_method in {GET,PUT} && web.response.request_authority startswith "127."' |
		jq -es 'length==4 and (map(.packet)[:3]==[6,11,48]) and .[2]["web.version"]==2 and
			.[-1].messages==12 and .[-1].requests==6 and .[-1].responses==6 and .[-1].fin==4 and
			.[-1].http1_connections==1 and .[-1].http2_connections==1 and .[-1].undecided==0 and
			(tostring|test("127.0.0.1|/replace|fixture=|request_path")|not)'
	"$${decode[@]}" --values web.response.status --where web.response |
		jq -es '([.[] | select(.kind=="field_value") | [.value,.rows]] | sort)==[["200",5],["404",1]]'
	"$${decode[@]}" --capture --where 'web.response.request_path==/part || web.response.request_path==/replace' |
		cmp - <(timeout 10 $(INSPECT) "$$dir/mixed" --capture --where 'frame.number in {11,48}')
	"$${decode[@]}" --capture-flows --where 'web.response.status=404' |
		cmp - <(timeout 10 $(INSPECT) "$$dir/mixed" --capture --where 'tcp.port=38084')
	# On the same port, a split method and split prior-knowledge
	# preface interleave. Stream 1 opens in packet 10 but the request
	# event completes in packet 11 on CONTINUATION.
	for stress in 0 1; do
		LC_ALL=C awk -v stress="$$stress" -f tests/differential/stream-records.awk -f tests/differential/web-mixed.awk >"$$dir/same$$stress"
	done
	shared='web.response.request_method=POST && web.response.request_path=/same && web.response.request_authority=COMMON.TEST'
	timeout 10 $(INSPECT) "$$dir/same0" --decode web 38080 --tsv web.version,web.response.status,web.request_in --where "$$shared" |
		tail -n+2 | cmp - <(printf '12\t2\t200\t10\n13\t1\t200\t8\n')
	timeout 10 $(INSPECT) "$$dir/same1" --decode web 38080 --where "$$shared" |
		jq -es 'length==103 and .[-1].http1_connections==51 and .[-1].http2_connections==51 and .[-1].pending==0 and .[-1].limit==0'
	timeout 10 $(INSPECT) "$$dir/same0" --decode web 38080 --where 'web.response.request_path contains "secret"' |
		jq -es 'length==1 and .[0].selected==0'
	timeout 10 $(INSPECT) "$$dir/same0" --decode web 38080 --interval 1 --where web.response |
		jq -es '.[0].profile=="web" and .[0].events==2 and .[0].packets==2'
	for arguments in '--decode http 38080,38084' '--decode web 38080,38080' '--decode web 80,0' '--decode web 80,' \
			'--decode http 38080 --transfers' '--decode web 38080 --transfers --transfers' \
			'--decode web 38080 --where web.transfer_time' '--decode web 38080 --tsv web.response.body_length' '--follow 1 --large --decode web' \
			'--decode web 38080 --tsv http.host' '--decode http 38080 --where web.response'; do
		status=0
		timeout 10 $(INSPECT) "$$dir/mixed" $$arguments >"$$dir/rejected" 2>/dev/null || status=$$?
		test "$$status" = 2
		test ! -s "$$dir/rejected"
	done
	$(MAKE) -s -f tests/differential/web-capture.mk check DIR="$$dir"
	$(MAKE) -s -f tests/differential/web-transfers.mk check DIR="$$dir"
	$(MAKE) -s -f tests/differential/web-object.mk check DIR="$$dir"
	$(MAKE) -s -f tests/differential/web-long.mk check DIR="$$dir"
	$(MAKE) -s -f tests/differential/web-expert.mk check DIR="$$dir"
