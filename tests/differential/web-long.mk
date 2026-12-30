# Complete large HTTP bodies and trailers without retaining the payload.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
INSPECT ?= build/inspect/inspect
TSHARK ?= tshark
EDITCAP ?= editcap
DIR ?= build/differential/web-profile

.PHONY: check
check:
	ulimit -s 4096
	dir=$(DIR)
	mkdir -p "$$dir"
	reference=$$(mktemp -d "$$dir/long.XXXXXXXX")
	trap 'rm -rf "$$reference"' EXIT
	for sample in fixed chunked close late-error; do
		LC_ALL=C awk -v scenario="$$sample" -f tests/differential/stream-records.awk -f tests/differential/web-object.awk >"$$dir/$$sample"
	done
	gzip -dc tests/differential/http2-peer.pcap.gz >"$$dir/peer"
	$(EDITCAP) -F pcapng "$$dir/chunked" "$$dir/one"
	$(EDITCAP) -F pcapng "$$dir/peer" "$$dir/two"
	cat "$$dir/one" "$$dir/two" >"$$dir/long"
	timeout 15 $(TSHARK) -n -r "$$dir/long" -d tcp.port==38080,http -d tcp.port==38082,http2 -q --export-objects http,"$$reference"
	# Match lengths to TShark's exported bytes, including the peer
	# response split into 321 interleaved HTTP/2 DATA frames.
	{
		printf '4\t1\t1\t%d\t/only\n' "$$(wc -c <"$$reference/only")"
		printf '73\t1\t2\t%d\t/only\n' "$$(wc -c <"$$reference/only(1)")"
		printf '325\t2\t3\t%d\t/beta\n' "$$(wc -c <"$$reference/beta")"
		printf '1045\t2\t1\t%d\t/alpha\n' "$$(wc -c <"$$reference/alpha")"
	} >"$$dir/long.reference"
	mixed=(timeout 15 $(INSPECT) "$$dir/long" --decode web 38080,38082 --transfers)
	"$${mixed[@]}" --tsv web.version,web.exchange_id,web.response.body_length,web.response.request_path |
		tail -n+2 | diff -u "$$dir/long.reference" -
	"$${mixed[@]}" --interval 1 --sum web.response.body_length |
		jq -es '.[-2].measures[0].sum=="2687024" and .[-1].transfers==4 and .[-1].limit==0 and .[-1].invalid==0'
	# Selection can span the old 1 MiB direction limit or hundreds of
	# HTTP/2 DATA frames interleaved with a second active response.
	object=(timeout 15 $(INSPECT) "$$dir/long" --decode web 38080,38082 --object --where)
	"$${object[@]}" 'web.version=1 && web.exchange_id=2' | cmp - "$$reference/only(1)"
	"$${object[@]}" 'web.response.request_path=/alpha' | cmp - "$$reference/alpha"
	"$${object[@]}" 'web.response.request_path=/beta' | cmp - "$$reference/beta"
	timeout 12 $(INSPECT) "$$dir/fixed" --decode web 38080 --object --where 'web.exchange_id=2' |
		cmp - <(head -c1048576 "$$reference/only(1)")
	timeout 12 $(INSPECT) "$$dir/close" --decode web 38080 --object --where 'web.exchange_id=2' |
		cmp - "$$reference/only(1)"
	status=0
	timeout 12 $(INSPECT) "$$dir/late-error" --decode web 38080 --object --where 'web.exchange_id=1' >"$$dir/refused" 2>/dev/null || status=$$?
	test "$$status" = 10
	test ! -s "$$dir/refused"
	# A split CRLF and a trailer complete at packet 73 in the chunked
	# response. In the close-delimited variant this packet is a bare FIN.
	for sample in chunked close; do
		timeout 12 $(INSPECT) "$$dir/$$sample" --decode web 38080 --transfers \
			--tsv web.response.body_length,web.response.headers_in,web.transfer_time_ticks --where web.exchange_id=2 |
			tail -n+2 | cmp - <(printf '73\t1048577\t6\t68\n')
	done
	timeout 12 $(INSPECT) "$$dir/late-error" --decode web 38080 --transfers |
		jq -es 'length==2 and .[0].packet==4 and .[1].invalid==1 and .[1].pending==1 and .[1].transfers==1'
