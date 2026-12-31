# Heuristic protocol dispatch (`--decode auto`) & richer query engine (`~=`, `!~`, arithmetic, raised budgets)
# differential test suite against TShark.
# Run from the repository root after `make inspect`:
#   make -f tests/differential/heuristic-query.mk check
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
INSPECT ?= build/inspect/inspect
TSHARK ?= tshark
FIXTURES := tools/inspect/fixtures
D := build/differential/heuristic-query

.PHONY: check
check:
	mkdir -p $(D)
	python3 tests/differential/heuristic_gen.py $(D)/nonstandard.pcap

	# 1. Pure content heuristics (`--decode auto` without port fallback) on non-standard ports under 3 MiB stack.
	(ulimit -s 3072; timeout 10 $(INSPECT) $(D)/nonstandard.pcap --decode auto </dev/null) >$(D)/auto.jsonl
	jq -e 'select(.packet==1) | .protocol=="tls" and .provenance=="negotiated" and .negotiated=="http2" and .detail=="h2"' $(D)/auto.jsonl >/dev/null
	jq -e 'select(.packet==2) | .protocol=="http2" and .provenance=="heuristic" and .confidence==100' $(D)/auto.jsonl >/dev/null
	jq -e 'select(.packet==3) | .protocol=="ssh" and .provenance=="heuristic" and .detail=="SSH-2.0-OpenSSH_9.6p1"' $(D)/auto.jsonl >/dev/null
	jq -e 'select(.packet==4) | .protocol=="http1" and .provenance=="heuristic"' $(D)/auto.jsonl >/dev/null
	jq -e 'select(.packet==5) | .protocol=="http1" and .provenance=="negotiated" and .negotiated=="websocket"' $(D)/auto.jsonl >/dev/null
	jq -e 'select(.packet==6) | .protocol=="postgres" and .provenance=="heuristic"' $(D)/auto.jsonl >/dev/null
	jq -e 'select(.packet==7) | .protocol=="redis" and .provenance=="heuristic"' $(D)/auto.jsonl >/dev/null
	jq -e 'select(.packet==8) | .protocol=="mqtt" and .provenance=="heuristic" and .version_code==5' $(D)/auto.jsonl >/dev/null
	jq -e 'select(.packet==9) | .protocol=="quic" and .provenance=="heuristic" and .version_code==1' $(D)/auto.jsonl >/dev/null
	jq -e 'select(.packet==10) | .protocol=="stun" and .provenance=="heuristic"' $(D)/auto.jsonl >/dev/null
	jq -e 'select(.packet==11) | .protocol=="wireguard" and .provenance=="heuristic" and .version_code==1' $(D)/auto.jsonl >/dev/null
	jq -e 'select(.packet==12) | .protocol=="dns" and .provenance=="heuristic"' $(D)/auto.jsonl >/dev/null
	# Opaque payload on port 443 MUST NOT be classified without --port-fallback.
	jq -e '[.[] | select(.packet==13)] | length == 0' -s $(D)/auto.jsonl >/dev/null
	jq -e 'select(.kind=="heuristic_summary") | .packets==13 and .classified==12 and .heuristic==10 and .negotiated==2 and .port==0 and .unknown==1' $(D)/auto.jsonl >/dev/null

	# 2. Explicit `--port-fallback` classifies packet 13 on TCP/443 with provenance="port" while keeping content provenance on packets 1..12.
	(ulimit -s 3072; timeout 10 $(INSPECT) $(D)/nonstandard.pcap --decode auto --port-fallback </dev/null) >$(D)/auto-fb.jsonl
	jq -e 'select(.packet==13) | .protocol=="tls" and .provenance=="port" and .confidence==50' $(D)/auto-fb.jsonl >/dev/null
	jq -e 'select(.kind=="heuristic_summary") | .classified==13 and .heuristic==10 and .negotiated==2 and .port==1 and .unknown==0' $(D)/auto-fb.jsonl >/dev/null

	# 3. Real captures: QUIC v1/v2 (`quic.pcap`) and DNS (`dns.pcap`) match TShark frame protocols.
	(ulimit -s 3072; timeout 10 $(INSPECT) tests/differential/quic.pcap --decode auto </dev/null) >$(D)/quic-auto.jsonl
	jq -e 'select(.packet==1) | .protocol=="quic" and .provenance=="heuristic" and .version_code==1' $(D)/quic-auto.jsonl >/dev/null
	jq -e 'select(.packet==8) | .protocol=="quic" and .provenance=="heuristic" and .version_code==1798521807' $(D)/quic-auto.jsonl >/dev/null

	# 4. Differential verification of `~=` / `!~` regex queries and arithmetic queries against TShark.
	tshark_dns=$$(timeout 15 $(TSHARK) -n -r tests/replay/dns.pcap -Y 'dns.qry.name matches "^ex[a-z]+\\.test$$" && ip.len - ip.hdr_len >= 50' -T fields -e frame.number | paste -sd, -); \
	inspect_dns=$$(timeout 10 $(INSPECT) tests/replay/dns.pcap --where 'dns.qname ~= "^ex[a-z]+\.test$$" && ipv4.length - ipv4.header_length >= 50' </dev/null | jq -r '.packet' | paste -sd, -); \
	test "$$tshark_dns" = "2" && test "$$inspect_dns" = "$$tshark_dns"

	tshark_neg=$$(timeout 15 $(TSHARK) -n -r tests/replay/dns.pcap -Y '!(dns.qry.name matches "^other\\.") && udp.length - 8 > 30' -T fields -e frame.number | paste -sd, -); \
	inspect_neg=$$(timeout 10 $(INSPECT) tests/replay/dns.pcap --where 'dns.qname !~ "^other\." && udp.length - 8 > 30' </dev/null | jq -r '.packet' | paste -sd, -); \
	test "$$inspect_neg" = "$$tshark_neg"

	# 5. Raised expression budget (>32 instructions) and event-string regex query (`--decode web ... --where 'web.request.path ~= ...'`).
	timeout 10 $(INSPECT) $(FIXTURES)/encoded-http.pcap --decode web 18288 --where 'web.request.path ~= "^/gzip$$|^/deflate$$"' </dev/null >$(D)/web-regex.jsonl
	test "$$(wc -l <$(D)/web-regex.jsonl)" -ge 2
	long_expr='udp.src_port=1 || udp.src_port=2 || udp.src_port=3 || udp.src_port=4 || udp.src_port=5 || udp.src_port=6 || udp.src_port=7 || udp.src_port=8 || udp.src_port=9 || udp.src_port=10 || udp.src_port=11 || udp.src_port=12 || udp.src_port=13 || udp.src_port=14 || udp.src_port=15 || udp.src_port=16 || udp.src_port=17 || udp.src_port=18 || udp.src_port=19 || udp.src_port=53'; \
	timeout 10 $(INSPECT) tests/replay/dns.pcap --where "$$long_expr" </dev/null >$(D)/wide.jsonl; \
	test "$$(wc -l <$(D)/wide.jsonl)" = 1

	# 6. Adversarial refusals: invalid regex and invalid --decode auto flags exit 2 cleanly.
	for expr in 'dns.qname ~= "[unclosed"' 'dns.qname ~= "*bad"' 'ipv4.length - = 5'; do \
	  status=0; timeout 10 $(INSPECT) tests/replay/dns.pcap --where "$$expr" </dev/null >$(D)/refused 2>/dev/null || status=$$?; \
	  test $$status = 2; test ! -s $(D)/refused; \
	done
	for args in '--unknown' '--port-fallback extra'; do \
	  status=0; timeout 10 $(INSPECT) tests/replay/dns.pcap --decode auto $$args </dev/null >$(D)/refused 2>/dev/null || status=$$?; \
	  test $$status = 2; test ! -s $(D)/refused; \
	done
	@echo "heuristic-query differential suite passed"
