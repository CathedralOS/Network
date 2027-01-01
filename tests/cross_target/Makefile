OMEGA ?= omega

TARGETS ?= linux_x86_64 linux_arm64 macos_arm64 macos_x86_64 windows_x86_64 windows_arm64

PURE_PACKAGES = \
	core/internet \
	protocols/ethernet \
	protocols/ipv4 \
	protocols/ipv6 \
	protocols/tcp \
	protocols/udp \
	protocols/dns \
	protocols/http \
	protocols/http2 \
	protocols/http3 \
	protocols/tls \
	protocols/quic \
	protocols/tunnel \
	protocols/app_wire \
	protocols/url \
	protocols/websocket \
	analysis/packet \
	analysis/dissector \
	analysis/query \
	analysis/capture/pcap \
	analysis/capture/pcapng \
	stack/reassembly \
	stack/endpoints/tcp_window \
	stack/sockets \
	stack/quic \
	stack/multicast \
	clients/http \
	clients/http/http2 \
	clients/socks5 \
	clients/ice \
	clients/dhcpv6 \
	clients/tls13 \
	clients/tls13_hybrid \
	clients/quic_native

.PHONY: check

check:
	@set -e; \
	for target in $(TARGETS); do \
		echo "=== Cross-target verify: $$target ($$(echo $(PURE_PACKAGES) | wc -w) pure packages) ==="; \
		for pkg in $(PURE_PACKAGES); do \
			timeout 120 $(OMEGA) --check --verify --target "$$target" "$$pkg/build.omg" </dev/null >/dev/null; \
		done; \
		echo "PASS $$target"; \
	done
