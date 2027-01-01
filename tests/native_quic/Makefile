SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
OMEGA ?= omega

.PHONY: check
check:
	timeout 180 $(OMEGA) --check --verify tests/native_quic/build.omg </dev/null
	timeout 180 $(OMEGA) build --build-dir build/native_quic tests/native_quic/build.omg </dev/null
	@echo "=== ELF dynamic libraries (must link ZERO libquiche/libssl/libcrypto) ==="
	@out=$$(ldd build/native_quic/native_quic 2>&1 || true); echo "$$out"; ! echo "$$out" | grep -E 'libquiche|libssl|libcrypto|libsoup|libglib'
	@umask 077; d=$$(mktemp -d "$$PWD/build/native_quic/run.XXXXXXXX"); \
	  trap 'rm -rf "$$d"' EXIT; \
	  timeout 20 build/native_quic/native_quic "$$d/live.pcap" "$$d/live.keys" </dev/null; \
	  test -s "$$d/live.pcap" && test -s "$$d/live.keys"; \
	  echo "=== TShark independent RFC 9001 decryption of live pure-Omega QUIC UDP capture ==="; \
	  tshark -r "$$d/live.pcap" -o "tls.keylog_file:$$d/live.keys" -Y quic -T fields \
	    -e frame.number -e quic.packet_length -e quic.long.packet_type -e quic.frame_type -e quic.stream_data > "$$d/tshark.tsv"; \
	  cat "$$d/tshark.tsv"; \
	  test "$$(wc -l < "$$d/tshark.tsv")" -eq 7; \
	  grep -q '474554202f717569632d6c6976652d7564700d0a' "$$d/tshark.tsv"; \
	  grep -q '4f4d4547412d515549432d3230302d4f4b0d0a' "$$d/tshark.tsv"; \
	  grep -qP '^4\t30\t\t(30,0|0x0+1e,0x0+)\t$$' "$$d/tshark.tsv"; \
	  grep -qP '^7\t30\t\t(28|0x0+1c)\t$$' "$$d/tshark.tsv"; \
	  tls_types=$$(tshark -r "$$d/live.pcap" -o "tls.keylog_file:$$d/live.keys" -Y tls.handshake.type -T fields -e tls.handshake.type | tr '\n' ','); \
	  echo "Decrypted TLS 1.3 handshake types: $$tls_types"; \
	  test "$$tls_types" = "1,2,8,11,15,20,20,"; \
	  echo "PURE-OMEGA QUIC v1 LIVE LOOPBACK UDP + INDEPENDENT TSHARK DECRYPTION (ZERO LIBQUICHE, ZERO OPENSSL) PASSED!"
