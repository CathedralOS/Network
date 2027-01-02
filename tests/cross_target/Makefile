OMEGA ?= omega
JOBS ?= 4

TARGETS ?= linux_x86_64 linux_arm64 macos_arm64 macos_x86_64 windows_x86_64 windows_arm64

PURE_PACKAGES = \
	core/internet \
	protocols/app_wire \
	protocols/arp \
	protocols/dhcp \
	protocols/dns \
	protocols/ethernet \
	protocols/git \
	protocols/http \
	protocols/http2 \
	protocols/http3 \
	protocols/icmp \
	protocols/ipv4 \
	protocols/ipv6 \
	protocols/mqtt \
	protocols/ndp \
	protocols/ntp \
	protocols/quic \
	protocols/resp \
	protocols/sse \
	protocols/stun \
	protocols/tcp \
	protocols/tls \
	protocols/tunnel \
	protocols/turn \
	protocols/udp \
	protocols/url \
	protocols/websocket \
	analysis/capture/pcap \
	analysis/capture/pcapng \
	analysis/conversations \
	analysis/dissector \
	analysis/dns \
	analysis/git \
	analysis/http \
	analysis/joins \
	analysis/ntp \
	analysis/packet \
	analysis/query \
	analysis/quic \
	analysis/resp \
	analysis/statistics \
	analysis/streams \
	analysis/stun \
	analysis/tcp \
	stack/configuration \
	stack/endpoints/tcp \
	stack/endpoints/tcp_window \
	stack/multicast \
	stack/neighbor \
	stack/pmtu \
	stack/quic \
	stack/reassembly \
	stack/routing \
	stack/simulation/link \
	stack/simulation/topology \
	stack/sockets \
	stack/transport \
	clients/alt_svc \
	clients/cache \
	clients/cookies \
	clients/cors \
	clients/dhcp \
	clients/dhcpv6 \
	clients/dns \
	clients/eventsource \
	clients/hsts \
	clients/http \
	clients/http/http2 \
	clients/ice \
	clients/ice_lite \
	clients/mqtt \
	clients/ntp \
	clients/quic_native \
	clients/racing \
	clients/socks5 \
	clients/stun \
	clients/stun_auth \
	clients/tls13 \
	clients/tls13_hybrid \
	clients/turn \
	clients/websocket \
	clients/websocket/http2 \
	tests/fuzz

.PHONY: check

check:
	@set -e; \
	for target in $(TARGETS); do \
		echo "=== Cross-target verify: $$target ($$(echo $(PURE_PACKAGES) | wc -w) pure packages, jobs=$(JOBS)) ==="; \
		printf '%s\n' $(PURE_PACKAGES) | xargs -P $(JOBS) -I{} sh -c \
			'timeout 240 "$(OMEGA)" --check --verify --target "'"$$target"'" "{}/build.omg" </dev/null >/dev/null || { echo "FAIL '"$$target"' {}" >&2; exit 255; }'; \
		echo "PASS $$target"; \
	done
