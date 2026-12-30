OMEGA ?= omega
RUN = timeout 120 $(OMEGA) build
# Keep large inspector modes within a six MiB Linux process stack.
SMALL_STACK = ulimit -s 6144 && timeout 10 build/inspect/inspect
PACKAGES = core/internet protocols/ethernet protocols/arp protocols/ipv4 protocols/ipv6 \
           protocols/icmp protocols/udp protocols/dhcp protocols/dns protocols/tcp \
           endpoints/tcp protocols/http protocols/tls protocols/websocket clients/dhcp clients/dns clients/cache \
           capture/pcap capture/pcapng analysis/packet analysis/query analysis/dns analysis/tcp analysis/http \
           simulation/link simulation/topology tools/inspect
PACKAGES += stack/reassembly stack/pmtu stack/configuration
PACKAGES += protocols/ndp stack/neighbor
PACKAGES += protocols/stun clients/stun
PACKAGES += protocols/mqtt clients/mqtt
PACKAGES += protocols/turn
PACKAGES += analysis/conversations
PACKAGES += clients/cookies
PACKAGES += analysis/streams protocols/http2
PACKAGES += analysis/statistics
PACKAGES += analysis/dissector protocols/ntp analysis/ntp analysis/stun
PACKAGES += protocols/quic analysis/quic
PACKAGES += stack/routing stack/transport stack/sockets
PACKAGES += endpoints/tcp_window
PACKAGES += protocols/url
PACKAGES += protocols/sse clients/eventsource
PACKAGES += clients/cors
PACKAGES += clients/hsts
PACKAGES += clients/alt_svc
PACKAGES += clients/racing
INTEGRATION = integrations/cathedral tests/replay
CHECKS = $(addprefix check-,$(PACKAGES) $(INTEGRATION))
.PHONY: test integration verify inspect loopback bench format-check $(CHECKS)
test: $(addprefix check-,$(PACKAGES))

$(CHECKS): check-%:
	@mkdir -p build/check/$*
	@$(RUN) --compare-tests --build-dir build/check/$* $*/build.omg </dev/null >build/check/$*/results.log 2>&1 || { cat build/check/$*/results.log; exit 1; }
	@count=$$(grep -c "passed on Psi interpreter, native; native/Psi comparison agrees" build/check/$*/results.log) && printf "%s %s\n" "$*" "$$count"

format-check:
	$(OMEGA) source format --check $$(git ls-files '*.omg')

inspect:
	$(RUN) --build-dir build/inspect tools/inspect/build.omg </dev/null
	timeout 10 build/inspect/inspect --fields </dev/null >build/fields.jsonl
	grep -Fq '"name":"dns.answer.ttl"' build/fields.jsonl
	timeout 10 build/inspect/inspect --filters </dev/null >build/filters.jsonl
	grep -Fq '"name":"tcp","type":"protocol","bare":true,"operators":[]' build/filters.jsonl
	grep -Fq '"name":"dns.qname","type":"hostname"' build/filters.jsonl
	timeout 10 build/inspect/inspect --filters extra </dev/null 2>/dev/null ; test $$? = 2
	timeout 10 build/inspect/inspect tests/replay/dns.pcap dns.answer.ttl </dev/null >build/ttl.jsonl
	cmp tests/replay/ttl.jsonl build/ttl.jsonl
	timeout 10 build/inspect/inspect tests/replay/dns.pcap dns.answer.ttl --where udp.src_port=53 </dev/null >build/answer.jsonl
	tail -n 1 tests/replay/ttl.jsonl | cmp - build/answer.jsonl
	timeout 10 build/inspect/inspect tests/replay/dns.pcap --tsv udp.src_port,dns.answer.ttl --where 'ipv4.src=192.0.2.0/24 && frame.contains=6578616d706c65 && dns.answer.ttl>=300' </dev/null >build/answer.tsv
	printf 'packet\tudp.src_port\tdns.answer.ttl\n2\t53\t300\n' | cmp - build/answer.tsv
	timeout 10 build/inspect/inspect tests/replay/dns.pcap --where 'udp.src_port=53 || unknown' </dev/null 2>/dev/null ; test $$? = 2
	$(SMALL_STACK) tests/replay/dns.pcap --conversations </dev/null >build/conversations.jsonl
	grep -Fq '"conversations":1,"skipped_packets":0,"limited_packets":0' build/conversations.jsonl
	$(SMALL_STACK) tests/replay/dns.pcap --endpoints --where dns.answer.ttl </dev/null >build/endpoints.jsonl
	grep -Fq '"port":53,"first":2,"last":2,"conversations":1,"sent":{"packets":1,"captured":"88"' build/endpoints.jsonl
	grep -Fq '"endpoints":2,"conversations":1,"skipped_packets":0,"limited_packets":0' build/endpoints.jsonl
	timeout 10 build/inspect/inspect tests/replay/dns.pcap --dns --where dns.answer.ttl </dev/null >build/dns-question.jsonl
	test "$$(wc -l <build/dns-question.jsonl)" = 1
	grep -Fq '"name":"example.test","request":1,"resolution":6,"delta_ticks":"6"' build/dns-question.jsonl
	$(SMALL_STACK) tools/inspect/fixtures/application.pcap --conversations --where 'tcp.stream=1 && flow.reverse=true' </dev/null >build/tls-match.jsonl
	grep -Fq '"first":9,"last":14' build/tls-match.jsonl
	grep -Fq '"stream":1,"matched_packets":2,"first_match":10,"last_match":14' build/tls-match.jsonl
	timeout 10 build/inspect/inspect tests/replay/dns.pcap --dns --where 'udp.stream=0 && flow.reverse=true' </dev/null | cmp - build/dns-question.jsonl
	status=0; timeout 10 build/inspect/inspect tools/inspect/fixtures/fragments.pcapng --reassemble --where tcp.stream </dev/null >build/invalid-flow.jsonl 2>/dev/null || status=$$?; test $$status = 2
	test ! -s build/invalid-flow.jsonl
	timeout 10 build/inspect/inspect tests/replay/dns.pcap --capture </dev/null >build/capture-copy.pcap
	cmp tests/replay/dns.pcap build/capture-copy.pcap
	timeout 10 build/inspect/inspect tests/replay/dns.pcap --capture --where dns.answer.ttl </dev/null >build/capture-answer.pcap
	{ head -c 24 tests/replay/dns.pcap; tail -c 104 tests/replay/dns.pcap; } | cmp - build/capture-answer.pcap
	timeout 10 build/inspect/inspect tests/replay/dns.pcap --capture --where 'frame.number=2 && frame.offset=128 && frame.status=ok && frame.dns_by_port=true' </dev/null | cmp - build/capture-answer.pcap
	timeout 10 build/inspect/inspect tests/replay/dns.pcap --capture --where tcp.seq </dev/null >build/capture-empty.pcap
	head -c 24 tests/replay/dns.pcap | cmp - build/capture-empty.pcap
	timeout 10 build/inspect/inspect tools/inspect/fixtures/section-selection.pcapng --capture --where frame.contains=450000 </dev/null >build/capture-subset.pcapng
	cmp tools/inspect/fixtures/section-subset.pcapng build/capture-subset.pcapng
	timeout 10 build/inspect/inspect tools/inspect/fixtures/section-selection.pcapng --capture --where 'frame.number=2 && frame.section=1 && frame.interface=0 && frame.time_ticks=66051 && frame.resolution=138 && frame.truncated=true && frame.status=short' </dev/null | cmp - build/capture-subset.pcapng
	timeout 10 build/inspect/inspect tools/inspect/fixtures/section-selection.pcapng --where '!frame.time_ticks && !frame.resolution && frame.offset=60' </dev/null >build/no-time.jsonl
	test "$$(wc -l <build/no-time.jsonl)" = 1
	grep -Fq '"packet":1,"section":0' build/no-time.jsonl
	timeout 10 build/inspect/inspect tools/inspect/fixtures/tcp.pcap --follow 1 </dev/null >build/provenance.jsonl
	! grep -Fq '"hex"' build/provenance.jsonl
	timeout 10 build/inspect/inspect tools/inspect/fixtures/tcp.pcap --follow 1 --hex </dev/null >build/follow.jsonl
	cmp tools/inspect/fixtures/follow.jsonl build/follow.jsonl
	$(SMALL_STACK) tools/inspect/fixtures/export.pcap --follow 1 --sequence </dev/null >build/sequence.jsonl
	grep -Fq '"packets":7,"samples":6,"ahead":0,"behind":0' build/sequence.jsonl
	timeout 10 build/inspect/inspect tools/inspect/fixtures/export.pcap --follow 1 --sequence --hex </dev/null >/dev/null 2>/dev/null ; test $$? = 2
	$(SMALL_STACK) tools/inspect/fixtures/objects.pcap --follow 1 --objects </dev/null >build/reduced-objects.jsonl
	cmp tools/inspect/fixtures/objects.jsonl build/reduced-objects.jsonl
	$(SMALL_STACK) tools/inspect/fixtures/export.pcap --follow 1 --raw-a </dev/null >build/export-a.bin
	printf '\000\377AB\n' | cmp - build/export-a.bin
	timeout 10 build/inspect/inspect tools/inspect/fixtures/export.pcap --follow 1 --raw-b </dev/null >build/export-b.bin
	printf R | cmp - build/export-b.bin
	timeout 10 build/inspect/inspect tools/inspect/fixtures/tcp.pcap --follow 1 --raw-a </dev/null >build/refused.bin 2>/dev/null ; test $$? = 9
	test ! -s build/refused.bin
	timeout 10 build/inspect/inspect tools/inspect/fixtures/export.pcap --follow 1 --raw-a --hex </dev/null >/dev/null 2>/dev/null ; test $$? = 2
	timeout 10 build/inspect/inspect tools/inspect/fixtures/application.pcap --follow 1 --http </dev/null >build/http-stream.jsonl
	grep -Fq '"method":"GET"' build/http-stream.jsonl
	grep -Fq '"opcode":1,"masked":true' build/http-stream.jsonl
	timeout 10 build/inspect/inspect tools/inspect/fixtures/application.pcap --follow 9 --tls </dev/null >build/tls-stream.jsonl
	grep -Fq '"start_packet":12,"end_packet":13,"header":5,"payload":3,"content_type":23' build/tls-stream.jsonl
	timeout 10 build/inspect/inspect tools/inspect/fixtures/fragments.pcapng --reassemble </dev/null >build/fragments.jsonl
	cmp tools/inspect/fixtures/fragments.jsonl build/fragments.jsonl
	timeout 10 build/inspect/inspect tools/inspect/fixtures/fragments.pcapng --reassemble --where 'dns.id=0x1234 && ipv6.destination.length=8' </dev/null >build/selected-fragments.jsonl
	test "$$(wc -l <build/selected-fragments.jsonl)" = 3
	grep -Fq '"kind":"fragment_source","packet":6,"source":5' build/selected-fragments.jsonl
	timeout 10 build/inspect/inspect tools/inspect/fixtures/fragments.pcapng --reassemble --where 'frame.number=6 && frame.link_type=101 && frame.time_ticks=5000000 && frame.length=86 && !frame.offset' </dev/null | cmp - build/selected-fragments.jsonl
	timeout 10 build/inspect/inspect tools/inspect/fixtures/fragments.pcapng --reassemble --where 'ipv6.fragment_more=true' </dev/null >build/stripped-fragment-header.jsonl
	test ! -s build/stripped-fragment-header.jsonl
	timeout 10 build/inspect/inspect tests/replay/dns.pcap --tree --where "dns.answer.ttl >= 300" </dev/null >build/tree.jsonl
	grep -Fq '"name":"dns.answer","parent":5,"offset":72,"file_offset":"200"' build/tree.jsonl
	timeout 10 build/inspect/inspect tests/replay/dns.pcap --stats --where dns.answer.ttl </dev/null >build/stats.jsonl
	grep -Fq '"scanned":2,"scanned_captured":"160","scanned_original":"160","packets":1,"captured":"88"' build/stats.jsonl
	grep -Fq '"parent":5,"name":"dns.answer","packets":1' build/stats.jsonl
	timeout 10 build/inspect/inspect tests/replay/dns.pcap --stats --where 'tcp.seq' </dev/null >build/empty-stats.jsonl
	test "$$(wc -l <build/empty-stats.jsonl)" = 11
	timeout 10 build/inspect/inspect tools/inspect/fixtures/fragments.pcapng --interval 5 </dev/null >build/interval.jsonl
	grep -Fq '"index":"11","late":true,"packets":1' build/interval.jsonl
	grep -Fq '"late":1,"untimed":0,"omitted":0,"saturated":false' build/interval.jsonl
	timeout 10 build/inspect/inspect tools/inspect/fixtures/section-selection.pcapng --interval 5 --where '!frame.time_ticks' </dev/null >build/untimed.jsonl
	grep -Fq '"index":null,"late":false,"packets":1' build/untimed.jsonl
	grep -Fq '"scanned":2,"packets":1' build/untimed.jsonl
	timeout 10 build/inspect/inspect tests/replay/dns.pcap --interval 0 </dev/null 2>/dev/null ; test $$? = 2
	timeout 10 build/inspect/inspect tests/replay/dns.pcap --interval 18446744073709551616 </dev/null 2>/dev/null ; test $$? = 2
	timeout 10 build/inspect/inspect tools/inspect/fixtures/tcp.pcap --follow 2 </dev/null 2>/dev/null ; test $$? = 8
	timeout 10 build/inspect/inspect tools/inspect/fixtures/tcp.pcap --follow 18446744073709551616 </dev/null 2>/dev/null ; test $$? = 2

loopback:
	$(RUN) --build-dir build/loopback examples/loopback/build.omg </dev/null
	timeout 10 build/loopback/loopback </dev/null
	$(RUN) --build-dir build/http-loopback examples/http/build.omg </dev/null
	timeout 10 build/http-loopback/http_loopback </dev/null

integration: $(addprefix check-,$(INTEGRATION)) inspect
	@$(MAKE) --no-print-directory -f examples/cathedral/Makefile replay
	timeout 10 build/check/tests/replay/replay </dev/null >build/dns.pcap
	cmp tests/replay/dns.pcap build/dns.pcap
	timeout 10 build/inspect/inspect tests/cathedral_http/exchange.pcap --follow 13 --http </dev/null >build/cathedral-http.jsonl
	cmp tests/cathedral_http/follow.jsonl build/cathedral-http.jsonl
	timeout 10 build/inspect/inspect tests/cathedral_stack/allowed.pcap --follow 11 --http </dev/null >build/stack-http.jsonl
	cmp tests/cathedral_stack/follow.jsonl build/stack-http.jsonl
	timeout 10 build/inspect/inspect tests/cathedral_stack/allowed.pcap --tsv dns.id,udp.src_port,dns.answer.a,dns.answer.ttl --where 'udp.checksum_status=2 && dns.qname=omega.invalid && dns.answer.a' </dev/null >build/stack-answer.tsv
	printf 'packet\tdns.id\tudp.src_port\tdns.answer.a\tdns.answer.ttl\n10\t11\t53\t167772674\t60\n' | cmp - build/stack-answer.tsv
	timeout 10 build/inspect/inspect tests/cathedral_stack/refused.pcap --tsv dns.id,udp.src_port,dns.answer.a,dns.answer.ttl --where 'udp.checksum_status=2 && dns.qname=omega.invalid && dns.answer.a' </dev/null >build/stack-refused.tsv
	printf 'packet\tdns.id\tudp.src_port\tdns.answer.a\tdns.answer.ttl\n11\t11\t53\t167772681\t60\n' | cmp - build/stack-refused.tsv
	timeout 10 build/inspect/inspect tests/cathedral_stack/refused.pcap --where tcp </dev/null >build/stack-denied.jsonl
	test ! -s build/stack-denied.jsonl

bench:
	$(RUN) --build-dir build/bench benchmarks/packet/build.omg </dev/null
	timeout 30 build/bench/packet_bench </dev/null

verify: format-check test loopback integration bench

.PHONY: psl
psl:
	$(RUN) --build-dir build/psl tests/psl/build.omg </dev/null
	timeout 10 build/psl/psl </dev/null

.PHONY: source-check
source-check:
	@$(MAKE) --no-print-directory -f examples/cathedral/Makefile check OMEGA="$(OMEGA)"
	@set -e; for package in $(PACKAGES) $(INTEGRATION) examples/loopback examples/http examples/simulation benchmarks/packet; do \
		timeout 120 $(OMEGA) --check --verify $$package/build.omg </dev/null; \
	done

.PHONY: idna
idna:
	$(RUN) --build-dir build/idna tests/idna/build.omg </dev/null
	timeout 10 build/idna/idna </dev/null
