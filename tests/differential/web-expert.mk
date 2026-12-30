# web-mixed.mk prepares the mixed, conflicting and long body fixtures.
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
	expert() {
		local capture="$$1"
		shift
		timeout 10 $(INSPECT) "$$dir/$$capture" --decode web 38080,38084 --expert "$$@"
	}
	for sample in mixed repeat open; do
		expert "$$sample" | jq -es 'length==1 and .[0].kind=="web_expert_summary" and .[0].findings==0'
	done
	# The first inconsistent segment is a TCP retransmission to TShark.
	# Check both the conflict and the raw sequence the decoder expected.
	timeout 10 $(TSHARK) -n -2 -r "$$dir/conflict" -Y tcp.analysis.retransmission -T fields \
		-e frame.number -e tcp.seq_raw -e tcp.len | awk '{print $$1 "\t" ($$2+$$3)}' >"$$dir/repeat-reference"
	expert conflict --tsv stream.expected_seq --where 'stream.conflict && flow.first=1 && stream.from_client=false' |
		tail -n+2 | cmp - "$$dir/repeat-reference"
	expert conflict | jq -es 'length==2 and .[0].kind=="web_expert" and .[0].issue=="conflicting_overlap" and
		.[0].packet==5 and .[0]."stream.issue"==12 and .[0]."stream.terminal"==1 and .[0]."flow.reverse"==1'
	expert conflict --where stream.unverified |
		jq -es 'length==1 and .[0].findings==1 and .[0].selected==0'
	# An unavailable prefix cannot be called a proven conflict. A
	# disagreement in the still-retained suffix remains verifiable.
	for damage in none tail; do
		LC_ALL=C awk -v damage="$$damage" -v pressure=31 -f tests/differential/stream-records.awk \
			-f tests/differential/large-repeats.awk >"$$dir/repeat-$$damage"
	done
	expert repeat-none --tsv stream.issue,stream.unverified,stream.expected_seq |
		tail -n+2 | cmp - <(printf '99\t13\t1\t7042\n')
	expert repeat-tail --tsv stream.issue,stream.conflict,stream.expected_seq |
		tail -n+2 | cmp - <(printf '99\t12\t1\t7042\n')
	timeout 10 $(EDITCAP) -F pcap "$$dir/chunked" "$$dir/expert-gap" 8
	timeout 10 $(TSHARK) -n -2 -r "$$dir/expert-gap" -Y tcp.analysis.lost_segment -T fields \
		-e frame.number -e tcp.seq_raw >"$$dir/gap-reference"
	expert expert-gap --tsv stream.expected_seq,stream.gap_bytes --where 'stream.issue=2 && stream.gap_bytes=16384' |
		awk 'NR>1 {print $$1 "\t" ($$2+$$3)}' | cmp - "$$dir/gap-reference"
	expert late-error --tsv stream.issue,stream.start_in --where stream.invalid |
		tail -n+2 | cmp - <(printf '72\t7\t6\n')
	timeout 10 $(INSPECT) "$$dir/late-error" --decode http 38080 --expert --tsv stream.issue,stream.start_in --where stream.invalid |
		tail -n+2 | cmp - <(printf '72\t7\t6\n')
	expert short --tsv stream.issue,stream.start_in --where stream.partial |
		tail -n+2 | cmp - <(printf '8\t10\t6\n')
	# Isolated nghttpd cancellation. SETTINGS ACK and RST share packet 26.
	gzip -dc tests/differential/http2-timing.pcap.gz >"$$dir/timing"
	timeout 10 $(TSHARK) -n -2 -r "$$dir/timing" -d tcp.port==38082,http2 -Y http2.rst_stream.error \
		-T fields -E occurrence=l -e frame.number -e http2.streamid -e http2.rst_stream.error >"$$dir/reset-reference"
	timing=(timeout 10 $(INSPECT) "$$dir/timing" --decode web 38082 --expert)
	"$${timing[@]}" --tsv web.exchange_id,stream.detail --where 'stream.reset && stream.terminal=false && web.request_in=14' |
		tail -n+2 | cmp - "$$dir/reset-reference"
	"$${timing[@]}" --values stream.issue --capacity 128 --where web.version=2 |
		jq -es '.[0].value=="18" and .[0].first_packet==26 and .[-1].findings==1 and .[-1].selected==1'
	LC_ALL=C awk -f tests/differential/stream-records.awk -f tests/differential/web-expert.awk >"$$dir/invalid-index"
	expert invalid-index | jq -es 'length==2 and .[0].issue=="header_error" and .[0].packet==6 and
		.[0]."web.exchange_id"==3 and .[0]."stream.start_in"==5 and .[0]."stream.terminal"==0 and
		.[-1].header_errors==1 and .[-1].responses==1 and (tostring | test("secret|token|private|sample.test")|not)'
	timeout 10 $(INSPECT) --filters |
		jq -es '[.[] | select(.mode=="--expert" and .scope=="web")] | length==17 and
			all(.tsv and .values) and any(.name=="stream.issue" and .type=="unsigned") and any(.name=="stream.limit" and .type=="flag")'
	for options in '--tsv stream.issue' '--where stream.partial' '--transfers --expert' '--expert --tsv' \
		'--expert --tsv web.request.path' '--expert --values web.transfer_time' '--expert --where web.response.request_authority'; do
		status=0
		timeout 10 $(INSPECT) "$$dir/mixed" --decode web 38080 $$options >"$$dir/rejected" 2>/dev/null || status=$$?
		test "$$status" = 2
		test ! -s "$$dir/rejected"
	done
