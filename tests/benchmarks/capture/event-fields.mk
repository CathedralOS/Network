# Build capture_bench and inspect before running. Optional BASELINE is a
# pre-change inspector compatible with the existing TLS record names.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
TIME ?= /usr/bin/time
INSPECT ?= build/inspect/inspect
GENERATOR ?= build/benchmarks/capture/capture_bench
BASELINE ?=
RUNS ?= 3

.PHONY: check
check:
	dir=$$(mktemp -d build/event-fields.XXXXXXXX)
	echo "$$dir"
	timeout 120 $(GENERATOR) T >"$$dir/tls.pcap"
	trap 'rm -f "$$dir/tls.pcap"' EXIT
	ulimit -s 4096
	timeout 30 $(GENERATOR) t >"$$dir/small.pcap"
	small=($(INSPECT) "$$dir/small.pcap" --decode tls 443)
	timeout 30 "$${small[@]}" --values tls.record.split | jq -se '
	    .[0].value=="0" and .[0].occurrences==994 and
	    .[1].value=="1" and .[1].occurrences==30' >/dev/null
	timeout 30 "$${small[@]}" --tsv tls.record.number,tls.record.start_packet,tls.record.split,tls.record.wire_length \
	    --where 'tls.record.split=true && tls.record.number=32' | tail -n+2 >"$$dir/split"
	printf '5\t32\t3\t1\t1024\n' | cmp - "$$dir/split"
	time_scan() {
	    local label=$$1; shift
	    timeout 120 $(TIME) -o "$$dir/timing" -a -f "$$label %e %U %S %M" "$$@" >/dev/null
	}
	run_scan() {
	    local label=$$1 binary=$$2
	    events=("$$binary" "$$dir/tls.pcap" --decode tls 443)
	    time_scan "$$label-tsv" "$${events[@]}" --tsv tls.record.length --where 'tls.record.number>=1'
	    time_scan "$$label-json" "$${events[@]}"
	}
	test "$$(timeout 120 $(INSPECT) "$$dir/tls.pcap" --decode tls 443 --tsv tls.record.wire_length \
	    --where 'tls.record.wire_length>tls.record.length && tls.record.split' | awk -F '\t' 'NR>1 && $$2==1024 {count++} END {print count}')" = 130816
	if test -n "$(BASELINE)"; then
	    timeout 15 $(BASELINE) --filters >"$$dir/old"
	    timeout 15 $(INSPECT) --filters >"$$dir/new"
	    grep -Fxf "$$dir/old" "$$dir/new" | cmp - "$$dir/old"
	fi
	for run in $$(seq 1 $(RUNS)); do
	    if test -n "$(BASELINE)"; then run_scan baseline "$(BASELINE)"; fi
	    run_scan current "$(INSPECT)"
	    time_scan mixed $(INSPECT) "$$dir/tls.pcap" --decode tls 443 --tsv tls.record.length,tls.record.wire_length \
	        --where 'tls.record.wire_length>tls.record.length && tls.record.split'
	done
	echo 'mode elapsed_s user_s system_s peak_kib'
	cat "$$dir/timing"
