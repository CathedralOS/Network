OMEGA ?= omega
RUN = timeout 420 $(OMEGA) build
# Keep large inspector modes within a six MiB Linux process stack.
SMALL_STACK = ulimit -s 6144 && timeout 10 build/inspect/inspect
PACKAGES = analysis/capture/pcap analysis/capture/pcapng analysis/conversations \
           analysis/dissector analysis/dns analysis/git analysis/http analysis/joins analysis/ntp analysis/packet \
           analysis/query analysis/quic analysis/resp analysis/statistics analysis/streams analysis/stun \
           analysis/tcp \
           clients/alt_svc clients/cache clients/cookies clients/cors clients/dhcp clients/dhcpv6 clients/dns \
           clients/eventsource clients/hsts clients/http clients/http/http2 clients/ice clients/mqtt clients/ntp \
           clients/quic_native clients/racing clients/socks5 clients/stun clients/tls13 clients/tls13_hybrid clients/websocket clients/websocket/http2 \
           core/internet \
           protocols/app_wire protocols/arp protocols/dhcp protocols/dns protocols/ethernet protocols/git protocols/http \
           protocols/http2 protocols/http3 protocols/icmp protocols/ipv4 protocols/ipv6 protocols/mqtt \
           protocols/ndp protocols/ntp protocols/quic protocols/resp protocols/sse protocols/stun \
           protocols/tcp protocols/tls protocols/tunnel protocols/turn protocols/udp protocols/url \
           protocols/websocket \
           stack/configuration stack/endpoints/tcp stack/endpoints/tcp_window stack/multicast stack/neighbor \
           stack/pmtu stack/quic stack/reassembly stack/routing stack/simulation/link \
           stack/simulation/topology stack/sockets stack/transport \
           tools/inspect
INTEGRATION = integrations/cathedral integrations/cathedral/streams tests/replay tests/schema tests/packages tests/fuzz examples/sharing/control
CHECKS = $(addprefix check-,$(PACKAGES) $(INTEGRATION))
.PHONY: test integration verify inspect loopback bench format-check $(CHECKS)
test: $(addprefix check-,$(PACKAGES))

$(CHECKS): check-%:
	@mkdir -p build/check/$*
	@$(RUN) --compare-tests --build-dir build/check/$* $*/build.omg </dev/null >build/check/$*/results.log 2>&1 || { cat build/check/$*/results.log; exit 1; }
	@count=$$(grep -c "passed on Psi interpreter, native; native/Psi comparison agrees" build/check/$*/results.log) && printf "%s %s\n" "$*" "$$count"

format-check:
	$(OMEGA) source format --check $$(git ls-files '*.omg')

.PHONY: packages
packages:
	@$(MAKE) --no-print-directory -f tests/packages/Makefile list

include tests/inspect.mk

loopback:
	$(RUN) --build-dir build/loopback examples/loopback/build.omg </dev/null
	timeout 10 build/loopback/loopback </dev/null
	$(RUN) --build-dir build/http-loopback examples/http/build.omg </dev/null
	timeout 10 build/http-loopback/http_loopback </dev/null

integration: $(addprefix check-,$(INTEGRATION)) inspect
	@$(MAKE) --no-print-directory -f examples/cathedral/Makefile replay
	@$(MAKE) --no-print-directory -f tests/tcp_linux/routers.mk replay
	@$(MAKE) --no-print-directory -f tests/tcp_linux/allowance.mk replay
	@$(MAKE) --no-print-directory -f tests/tcp_linux/idle.mk replay
	@$(MAKE) --no-print-directory -f tests/tcp_linux/timestamps.mk replay
	@$(MAKE) --no-print-directory -f tests/tcp_linux/throughput.mk replay
	@$(MAKE) --no-print-directory -f tests/tcp_linux/pmtu.mk replay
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
	$(RUN) --build-dir build/benchmarks/packet tests/benchmarks/packet/build.omg </dev/null
	timeout 30 build/benchmarks/packet/packet_bench </dev/null

verify: format-check test loopback integration bench
	@$(MAKE) --no-print-directory -f tests/packages/Makefile catalog

.PHONY: psl
psl:
	$(RUN) --build-dir build/psl tests/psl/build.omg </dev/null
	timeout 10 build/psl/psl </dev/null

.PHONY: source-check
source-check:
	@$(MAKE) --no-print-directory -f examples/cathedral/Makefile check OMEGA="$(OMEGA)"
	@set -e; for package in $(PACKAGES) $(INTEGRATION) examples/loopback examples/http examples/simulation examples/events examples/concurrent examples/sharing examples/listening examples/streams examples/resources integrations/cathedral/http tests/tcp_linux tests/benchmarks/packet; do \
		timeout 120 $(OMEGA) --check --verify $$package/build.omg </dev/null; \
	done

.PHONY: idna
idna:
	$(RUN) --build-dir build/idna tests/idna/build.omg </dev/null
	timeout 10 build/idna/idna </dev/null
