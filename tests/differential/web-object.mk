# Save exactly one complete representation selected from the web profile.
# web-mixed.mk builds the input capture before this target.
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
	reference=$$(mktemp -d "$$dir/export.XXXXXXXX")
	trap 'rm -rf "$$reference"' EXIT
	timeout 15 $(TSHARK) -n -r "$$dir/mixed" -d tcp.port==38080,http -d tcp.port==38084,http2 -q --export-objects http,"$$reference"
	object=(timeout 12 $(INSPECT) "$$dir/mixed" --decode web 38080,38084 --object --where)
	"$${object[@]}" 'web.response.request_path=/part' | cmp - "$$reference/part"
	"$${object[@]}" 'flow.first=1 && web.exchange_id=1' | cmp - "$$reference/intro"
	"$${object[@]}" 'web.response.status=404' | cmp - "$$reference/absent"
	# The peer echoed the PUT body. TShark can export both request
	# and response, with platform-specific filename escaping.
	replace=$$(find "$$reference" -name 'replace*' -print -quit)
	test "$$(wc -c <"$$replace")" = 49301
	"$${object[@]}" 'flow.first=17 && web.exchange_id=3' | cmp - "$$replace"
	"$${object[@]}" 'web.response.request_path=/replace && web.transfer_time>0.01' | cmp - "$$replace"
	"$${object[@]}" 'web.response.request_method=HEAD' >"$$dir/empty"
	test ! -s "$$dir/empty"
	# Stream IDs 13 and 15 share a response packet and are not object ordinals.
	h2=tools/inspect/fixtures/http2.pcap
	timeout 10 $(TSHARK) -n -r "$$h2" -d tcp.port==38082,http2 -q --export-objects http,"$$reference"
	for stream in 13 15; do
		name=a
		if test "$$stream" = 15; then name=b; fi
		timeout 12 $(INSPECT) "$$h2" --decode web 38082 --transfers --object --where "web.exchange_id=$$stream" | cmp - "$$reference/$$name"
	done
	for sample in repeat conflict open short bad-chunk limit; do
		LC_ALL=C awk -v scenario="$$sample" -f tests/differential/stream-records.awk -f tests/differential/web-object.awk >"$$dir/$$sample"
	done
	timeout 10 $(INSPECT) "$$dir/repeat" --decode web 38080 --object --where 'web.exchange_id=1' | cmp - <(printf verified)
	# Change only stream 15's declared response length. Refuse stream 13 too.
	cp "$$h2" "$$dir/disagreement"
	printf '\070' | dd of="$$dir/disagreement" bs=1 seek=$$((1008+182)) conv=notrunc status=none
	reject() {
		local expected=$$1 actual=0
		shift
		timeout 12 $(INSPECT) "$$@" >"$$dir/refused" 2>/dev/null || actual=$$?
		test "$$actual" = "$$expected"
		test ! -s "$$dir/refused"
	}
	# Identity representations need no optional codec. The decoded
	# limit still applies to the selected body including an exact fit.
	decoded=("$$dir/mixed" --decode web 38080,38084 --decoded)
	timeout 12 $(INSPECT) "$${decoded[@]}" --max-bytes 6 --where 'flow.first=1 && web.exchange_id=1' | cmp - "$$reference/intro"
	reject 4 "$${decoded[@]}" --max-bytes 5 --where 'flow.first=1 && web.exchange_id=1'
	reject 2 "$${decoded[@]}"
	reject 2 "$${decoded[@]}" --max-bytes
	reject 2 "$${decoded[@]}" --max-bytes 6
	reject 2 "$${decoded[@]}" --object --where web.response
	reject 2 "$$dir/mixed" --decode web 38080 --object --max-bytes 6 --where web.response
	reject 2 "$$dir/mixed" --decode http 38080 --decoded --where http.response
	for maximum in 0 -1 536870913 18446744073709551616 1GiB; do
		reject 2 "$${decoded[@]}" --max-bytes "$$maximum" --where web.response
	done
	reject 9 "$$dir/conflict" --decode web 38080 --decoded --where web.exchange_id=1
	reject 10 "$$dir/bad-chunk" --decode web 38080 --decoded --where web.exchange_id=1
	reject 2 "$$dir/mixed" --decode web 38080,38084 --object
	reject 2 "$$dir/mixed" --decode http 38080 --object --where http.response
	reject 11 "$$dir/mixed" --decode web 38080,38084 --object --where web.response.status=500
	reject 23 "$$dir/mixed" --decode web 38080,38084 --object --where web.response.status=200
	reject 23 "$$h2" --decode web 38082 --object --where frame.number=10
	reject 10 "$$dir/disagreement" --decode web 38082 --object --where web.exchange_id=13
	for sample in conflict open short bad-chunk limit; do
		case "$$sample" in
			conflict|open) code=9 ;;
			limit) code=4 ;;
			*) code=10 ;;
		esac
		reject "$$code" "$$dir/$$sample" --decode web 38080 --object --where web.exchange_id=1
	done
	status=0
	"$${object[@]}" 'web.response.request_path=/replace' >/dev/full 2>/dev/null || status=$$?
	test "$$status" = 6

# Optional Linux test. Delay a positioned read of a disposable file.
# Change a byte in the final unrelated section during preflight,
# then separately force a mismatch on the first body cache refill.
.PHONY: change
change:
	ulimit -s 4096
	dir=$$(mktemp -d "$(DIR)/change.XXXXXXXX")
	trap 'rm -rf "$$dir"' EXIT
	for section in {1..8}; do cat "$(DIR)/mixed"; done >"$$dir/original"
	cp "$$dir/original" "$$dir/input"
	export_body=($(INSPECT) "$$dir/input" --decode web 38080,38084 --object --where 'flow.first=1 && web.exchange_id=1')
	timeout 15 strace -e trace=pread64 -o "$$dir/first.trace" "$${export_body[@]}" >"$$dir/control"
	printf 'first\n' | cmp - "$$dir/control"
	length=$$(stat -c%s "$$dir/input")
	preflight=$$(awk -v extent="$$length" '/^pread64/ { ++calls; if ($$NF+0>0 && $$(NF-2)+$$NF==extent) last=calls } END { print last }' "$$dir/first.trace")
	refill=$$(awk '/^pread64/ { ++calls; if ($$NF+0>0) last=calls } END { print last }' "$$dir/first.trace")
	test "$$preflight" -ge 6
	test "$$refill" -gt "$$preflight"
	for call in "$$preflight" "$$refill"; do
		seek=$$((length-1))
		if test "$$call" = "$$refill"; then seek=0; fi
		cp "$$dir/original" "$$dir/input"
		trace="$$dir/$$call.trace"
		timeout 15 strace -e trace=pread64 -e inject=pread64:delay_enter=2s:when=$$call \
			-o "$$trace" "$${export_body[@]}" >"$$dir/output" 2>"$$dir/diagnostic" &
		process=$$!
		for attempt in {1..300}; do
			if test -f "$$trace" && test "$$(grep -c '^pread64.* = ' "$$trace" || true)" -ge $$((call-1)); then break; fi
			sleep 0.01
		done
		printf '\376' | dd of="$$dir/input" bs=1 seek="$$seek" conv=notrunc status=none
		status=0
		wait "$$process" || status=$$?
		test "$$status" = 18
		grep -q 'capture changed' "$$dir/diagnostic"
		test ! -s "$$dir/output"
	done
