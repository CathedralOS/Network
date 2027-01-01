# Run from the root after make inspect. The optional provider is Linux x86-64.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
OMEGA ?= omega
INSPECT ?= build/inspect/inspect
TSHARK ?= tshark
FIXTURES := tools/inspect/fixtures
DECODED := timeout 10 build/decoded/inspect_decoded
D := build/differential/encoded
.PHONY: check
check:
	mkdir -p $(D)
	timeout 180 $(OMEGA) build --build-dir build/decoded tools/inspect/decoded.omg </dev/null
	printf 'One response, two protocol versions.\n' >$(D)/plain
	ulimit -s 5632; \
	for version in http http2; do \
	  capture=$(FIXTURES)/encoded-$$version.pcap; \
	  port=18288; option=; if test $$version = http2; then port=18289; option=--http2; fi; \
	  dir=$$(mktemp -d $(D)/$$version.XXXXXXXX); \
	  timeout 15 $(TSHARK) -n -r "$$capture" -d tcp.port==$$port,$$version -q --export-objects http,"$$dir"; \
	  $(DECODED) "$$capture" --follow 1 $$option --objects >"$$dir/catalog"; \
	  jq -es '.[0:3]|map(.content_encoding)==["gzip","deflate","br"] and map(.length)==[56,44,35]' "$$dir/catalog"; \
	  number=0; \
	  for name in gzip deflate brotli; do \
	    number=$$((number+1)); \
	    cmp $(D)/plain "$$dir/$$name"; \
	    $(DECODED) "$$capture" --follow 1 --large $$option --decoded $$number --max-bytes 37 | cmp - "$$dir/$$name"; \
	    status=0; $(DECODED) "$$capture" --follow 1 --large $$option --decoded $$number --max-bytes 36 >$(D)/rejected 2>/dev/null || status=$$?; \
	    test $$status = 4; test ! -s $(D)/rejected; \
	    $(DECODED) "$$capture" --follow 1 $$option --decoded $$number | cmp - "$$dir/$$name"; \
	    $(DECODED) "$$capture" --follow 1 $$option --object $$number >"$$dir/body"; \
	    timeout 10 $(INSPECT) "$$capture" --follow 1 $$option --object $$number | cmp - "$$dir/body"; \
	    test "$$(wc -c <"$$dir/body")" = "$$(jq -s ".[$$((number-1))].length" "$$dir/catalog")"; \
	  done; \
	done
	@ulimit -s 5632; capture=$(FIXTURES)/encoded-http.pcap; \
	for pair in 4:17 5:17 6:17 7:4 8:16 9:17; do \
	  number=$${pair%:*}; status=0; \
	  $(DECODED) "$$capture" --follow 1 --decoded $$number >$(D)/rejected 2>$(D)/diagnostic || status=$$?; \
	  test "$$status" = "$${pair#*:}"; test ! -s $(D)/rejected; \
	  status=0; $(DECODED) "$$capture" --follow 1 --large --decoded $$number --max-bytes 262144 >$(D)/rejected 2>/dev/null || status=$$?; \
	  test "$$status" = "$${pair#*:}"; test ! -s $(D)/rejected; \
	  $(DECODED) "$$capture" --follow 1 --object $$number >$(D)/stored; test -s $(D)/stored; \
	done
	@status=0; timeout 10 $(INSPECT) $(FIXTURES)/encoded-http.pcap --follow 1 --decoded 1 >$(D)/rejected 2>$(D)/diagnostic || status=$$?; \
	test $$status = 15; test ! -s $(D)/rejected
	$(DECODED) $(FIXTURES)/objects.pcap --follow 1 --decoded 2 >$(D)/plain-body
	timeout 10 $(INSPECT) $(FIXTURES)/objects.pcap --follow 1 --object 2 | cmp - $(D)/plain-body

	$(DECODED) $(FIXTURES)/encoded-http.pcap --follow 1 --large --decoded 7 | cmp - <(head -c 262145 /dev/zero)
	timeout 10 $(INSPECT) $(FIXTURES)/objects.pcap --follow 1 --large --decoded 2 | cmp - $(D)/plain-body
	@status=0; timeout 10 $(INSPECT) $(FIXTURES)/encoded-http.pcap --follow 1 --large --decoded 1 >$(D)/rejected 2>/dev/null || status=$$?; \
	test $$status = 15; test ! -s $(D)/rejected
	@for args in '--decoded 0' '--decoded 1 extra' '--decoded 1 --max-bytes' '--decoded 2 --max-bytes 0' \
	    '--decoded 1 --max-bytes 536870913' '--decoded 1 --max-bytes 12 extra' '--object 1 --max-bytes 10'; do \
	    status=0; $(DECODED) $(FIXTURES)/encoded-http.pcap --follow 1 --large $$args >$(D)/rejected 2>/dev/null || status=$$?; \
	    test $$status = 2; test ! -s $(D)/rejected; \
	done
	@status=0; (ulimit -v 65536 && $(DECODED) $(FIXTURES)/encoded-http.pcap --follow 1 --large --decoded 1) >$(D)/rejected 2>/dev/null || status=$$?; \
	test $$status = 4; test ! -s $(D)/rejected
	$(MAKE) -f tests/differential/coding-pairs.mk check
	$(MAKE) -f tests/differential/web-decoded.mk check
	$(MAKE) -f tests/differential/tls-decrypt.mk check
	$(MAKE) -f tests/differential/tls-apps-decrypt.mk check
	$(MAKE) -f tests/differential/quic-decrypt.mk check
	$(MAKE) -f tests/differential/http3-decrypt.mk check
	$(MAKE) -f tests/differential/session.mk check
	$(MAKE) -f tests/differential/heuristic-query.mk check
	$(MAKE) -f tests/differential/x509-ja4.mk check
	$(MAKE) -f tests/differential/tunnels-infra.mk check
	$(MAKE) -f tests/differential/l7-services.mk check



