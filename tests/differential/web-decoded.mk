# Select across independent captures and apply one explicit output cap
# to the intermediate representation as well as the decoded response.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
EDITCAP ?= editcap
INSPECT ?= build/inspect/inspect
DECODED ?= build/decoded/inspect_decoded
FIXTURES ?= tools/inspect/fixtures
D ?= build/differential/encoded

.PHONY: check
check:
	ulimit -s 4096
	mkdir -p "$(D)"
	dir=$$(mktemp -d "$(D)/web.XXXXXXXX")
	printf 'One response, two protocol versions.\n' >"$$dir/plain"
	for sample in encoded-http encoded-http2 pairs-http pairs-http2; do
		$(EDITCAP) -F pcapng "$(FIXTURES)/$$sample.pcap" "$$dir/$$sample"
	done
	cat "$$dir/"{encoded-http,encoded-http2,pairs-http,pairs-http2} >"$$dir/mixed"
	export_body=(timeout 15 $(DECODED) "$$dir/mixed" --decode web 18288,18289 --decoded)
	reject() {
		local expected=$$1 actual=0
		shift
		"$$@" >"$$dir/refused" 2>"$$dir/reason" || actual=$$?
		test "$$expected" = "$$actual"
		test ! -s "$$dir/refused"
	}
	for version in 1 2; do
		select="web.version=$$version && web.response.request_path"
		for path in gzip deflate brotli; do
			"$${export_body[@]}" --max-bytes 37 --where "$$select=/$$path" | cmp - "$$dir/plain"
			reject 4 "$${export_body[@]}" --max-bytes 36 --where "$$select=/$$path"
		done
		for inner in gzip deflate br zstd; do
			for outer in gzip deflate br zstd; do
				"$${export_body[@]}" --where "$$select=/$$inner-$$outer" | cmp - "$$dir/plain"
			done
		done
		"$${export_body[@]}" --max-bytes 56 --where "$$select=/gzip-br" | cmp - "$$dir/plain"
		reject 4 "$${export_body[@]}" --max-bytes 55 --where "$$select=/gzip-br"
		"$${export_body[@]}" --max-bytes 37 --where "$$select=/zunknown" | cmp - "$$dir/plain"
		reject 4 "$${export_body[@]}" --max-bytes 36 --where "$$select=/zstandard"
		reject 4 "$${export_body[@]}" --where "$$select=/zwindow"
		reject 16 "$${export_body[@]}" --where "$$select=/zdictionary"
		for path in ztruncated zextra zchecksum zjoined; do
			reject 17 "$${export_body[@]}" --where "$$select=/$$path"
		done
		reject 16 "$${export_body[@]}" --where "$$select=/triple"
		reject 17 "$${export_body[@]}" --where "$$select=/damaged"
		reject 17 "$${export_body[@]}" --where "$$select=/reversed"
	done
	"$${export_body[@]}" --where 'web.response.request_path=/oversize' | cmp - <(head -c262145 /dev/zero)
	reject 4 "$${export_body[@]}" --max-bytes 262144 --where 'web.response.request_path=/oversize'
	reject 16 "$${export_body[@]}" --where 'web.response.request_path=/ambiguous'
	for path in short double extra mismatch; do
		reject 17 "$${export_body[@]}" --where "web.response.request_path=/$$path"
	done
	reject 23 "$${export_body[@]}" --where 'web.response.request_path=/gzip'
	reject 11 "$${export_body[@]}" --where 'web.response.request_path=/missing'
	reject 15 timeout 10 $(INSPECT) "$$dir/mixed" --decode web 18288,18289 --decoded --where 'web.response.request_path=/oversize'
	grep -q inspect_decoded "$$dir/reason"
