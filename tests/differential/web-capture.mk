# Run on the sections and split messages from web-mixed.mk.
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
	# Match a request and response from each section. Ask TShark for
	# contributing TCP segments, including the PUT body.
	timeout 15 $(TSHARK) -n -2 -r "$$dir/mixed" -d tcp.port==38080,http -d tcp.port==38084,http2 \
		-Y 'http.request.uri=="/part" || (http2.streamid==3 && http2.type in {0,1,9})' -T fields -e frame.number -e tcp.segment |
		tr ',\t' '\n' | sed '/^$$/d' | sort -nu >"$$dir/ids"
	test "$$(wc -l <"$$dir/ids")" = 11
	timeout 10 $(INSPECT) "$$dir/mixed" --capture --where "frame.number in {$$(paste -sd, "$$dir/ids")}" >"$$dir/expected"
	for ports in 38080,38084 38084,38080; do
		timeout 10 $(INSPECT) "$$dir/mixed" --decode web "$$ports" --capture-exchanges \
			--where 'web.response.request_path=/part || web.response.request_path=/replace' | cmp - "$$dir/expected"
	done
	# Keep only the packets containing message bytes, in capture order.
	for where in 'web.version=1' 'web.version=2' 'web.response.request_path=/same' 'web.request.method=POST'; do
		case "$$where" in
			web.version=1) packets='5 8 13' ;;
			web.version=2) packets='10 11 12 14' ;;
			*) packets='5 8 10 11 12 13 14' ;;
		esac
		timeout 10 $(EDITCAP) -F pcap -r "$$dir/same0" "$$dir/expected" $$packets
		timeout 10 $(INSPECT) "$$dir/same0" --decode web 38080 --capture-exchanges --where "$$where" | cmp - "$$dir/expected"
	done
	upgrade=tools/inspect/fixtures/application.pcap
	timeout 10 $(EDITCAP) -F pcap -r "$$upgrade" "$$dir/expected" 4 5 6
	timeout 10 $(INSPECT) "$$upgrade" --decode web 80 --capture-exchanges --where 'web.response.status=101' | cmp - "$$dir/expected"
	# A selected HTTP/1.1 request missing its final response must also
	# withhold matching HTTP/2 traffic, but unselected pairs are optional.
	timeout 10 $(EDITCAP) -F pcapng -r tools/inspect/fixtures/objects.pcap "$$dir/cut" 1-10
	cat "$$dir/cut" "$$dir/http2" >"$$dir/short-http"
	timeout 10 $(INSPECT) "$$dir/short-http" --decode web 38080,38084 --capture-exchanges --where 'web.request.method=PUT' |
		cmp - <(timeout 10 $(INSPECT) "$$dir/short-http" --capture --where 'frame.number in {32,34,36,39,42,43,44,46}')
	# HTTP/2 requires complete frame history, including unselected streams.
	timeout 10 $(EDITCAP) -F pcapng -r "$$dir/uploads" "$$dir/cut" 1-25
	cat "$$dir/http" "$$dir/cut" >"$$dir/short-http2"
	LC_ALL=C awk -v scenario=batch -f tests/differential/stream-records.awk -f tests/differential/http2-requests.awk >"$$dir/batch"
	for sample in short-http short-http2 batch; do
		expected=10
		where='web.version=1'
		case "$$sample" in
			short-http) where='web.request.path=/part || web.request.method=PUT' ;;
			batch) expected=4 ;;
		esac
		status=0
		timeout 10 $(INSPECT) "$$dir/$$sample" --decode web 38080,38084 --capture-exchanges \
			--where "$$where" >"$$dir/refused" 2>/dev/null || status=$$?
		test "$$status" = "$$expected"
		test ! -s "$$dir/refused"
	done
