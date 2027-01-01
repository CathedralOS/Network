# Run at the repository root. All peers bind only loopback.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
OMEGA ?= omega
DNSMASQ ?= /usr/sbin/dnsmasq
.PHONY: check resolver
check: resolver
	$(MAKE) idna psl
	$(MAKE) -f tests/url_interop/Makefile
	$(MAKE) -f tests/https/Makefile
	$(MAKE) -f tests/streaming/Makefile
	$(MAKE) -f tests/eventsource/Makefile
	$(MAKE) -f tests/http_retry/Makefile
	$(MAKE) -f tests/proxy/Makefile
	$(MAKE) -f tests/proxy/secure/Makefile
	$(MAKE) -f tests/schema/Makefile
	$(MAKE) -f tests/browser_stream/Makefile
	$(MAKE) -f tests/doh/Makefile
	$(MAKE) -f tests/svcb/Makefile
	$(MAKE) -f tests/navigation/Makefile
	$(MAKE) -f tests/resources/Makefile
	$(MAKE) -f tests/pool/Makefile
	$(MAKE) -f tests/scheduled/Makefile
	$(MAKE) -f tests/cors/Makefile
	$(MAKE) -f tests/hsts/Makefile
	$(MAKE) -f tests/strict/Makefile
	$(MAKE) -f tests/websocket/Makefile
	$(MAKE) -f tests/mqtt/Makefile
	$(MAKE) -f tests/wss/Makefile
	$(MAKE) -f tests/wss_browser/Makefile
	$(MAKE) -f tests/stun_auth/Makefile
	$(MAKE) -f tests/ice/Makefile
	$(MAKE) -f tests/ice_full/Makefile check
	$(MAKE) -f tools/capture/Makefile check
	$(MAKE) -f tools/segments/Makefile compare
	$(MAKE) inspect
	$(MAKE) -f tests/benchmarks/capture/Makefile rollover-small acked-small acked-peer-small acked-refusals
	$(MAKE) -f tests/schema/conversations.mk check
	$(MAKE) -f tests/schema/packets.mk check
	$(MAKE) -f tests/schema/expert.mk check
	$(MAKE) -f tests/schema/tcp.mk check
	$(MAKE) -f tests/differential/Makefile
	$(MAKE) -f tests/differential/encoded.mk
	$(MAKE) -f examples/simulation/Makefile compare

resolver:
	timeout 120 $(OMEGA) build --build-dir build/resolver-example examples/resolver/build.omg </dev/null
	@$(DNSMASQ) --no-daemon --conf-file=examples/resolver/dnsmasq.conf >build/resolver-example/dnsmasq.log 2>&1 & peer=$$!; \
	  trap 'kill "$$peer" 2>/dev/null || :; wait "$$peer" || :' EXIT; \
	  sleep .3; kill -0 "$$peer"; timeout 15 build/resolver-example/resolver </dev/null

.PHONY: isolated-turn
isolated-turn:
	$(MAKE) -f tests/turn/Makefile isolated
