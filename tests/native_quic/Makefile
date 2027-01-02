SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
OMEGA ?= omega
PYTHON ?= python3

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
	  echo "PURE-OMEGA QUIC v1 LIVE LOOPBACK UDP + INDEPENDENT TSHARK DECRYPTION (ZERO LIBQUICHE, ZERO OPENSSL) PASSED!"; \
	  echo "=== Pure-Omega ECDSA P-256 live loopback UDP + independent TShark decryption ==="; \
	  timeout 20 build/native_quic/native_quic --p256-loopback "$$d/p256_live.pcap" "$$d/p256_live.keys" </dev/null; \
	  test -s "$$d/p256_live.pcap" && test -s "$$d/p256_live.keys"; \
	  tshark -r "$$d/p256_live.pcap" -o "tls.keylog_file:$$d/p256_live.keys" -Y quic -T fields \
	    -e frame.number -e quic.packet_length -e quic.long.packet_type -e quic.frame_type -e quic.stream_data > "$$d/p256_tshark.tsv"; \
	  test "$$(wc -l < "$$d/p256_tshark.tsv")" -eq 7; \
	  grep -q '474554202f717569632d6c6976652d7564700d0a' "$$d/p256_tshark.tsv"; \
	  grep -q '4f4d4547412d515549432d3230302d4f4b0d0a' "$$d/p256_tshark.tsv"; \
	  p256_sig=$$(tshark -r "$$d/p256_live.pcap" -o "tls.keylog_file:$$d/p256_live.keys" -Y 'tls.handshake.sig_hash_alg' -T fields -e tls.handshake.sig_hash_alg | tr '\n' ','); \
	  echo "Pure-Omega P-256 QUIC loopback CertificateVerify sig_alg=$$p256_sig"; \
	  echo "$$p256_sig" | grep -qiE '(^|,)0x0*403(,|$$)'; \
	  echo "=== Pure-Omega ECDSA P-384 live loopback UDP + independent TShark decryption ==="; \
	  timeout 20 build/native_quic/native_quic --p384-loopback "$$d/p384_live.pcap" "$$d/p384_live.keys" </dev/null; \
	  test -s "$$d/p384_live.pcap" && test -s "$$d/p384_live.keys"; \
	  tshark -r "$$d/p384_live.pcap" -o "tls.keylog_file:$$d/p384_live.keys" -Y quic -T fields \
	    -e frame.number -e quic.packet_length -e quic.long.packet_type -e quic.frame_type -e quic.stream_data > "$$d/p384_tshark.tsv"; \
	  test "$$(wc -l < "$$d/p384_tshark.tsv")" -eq 7; \
	  grep -q '474554202f717569632d6c6976652d7564700d0a' "$$d/p384_tshark.tsv"; \
	  grep -q '4f4d4547412d515549432d3230302d4f4b0d0a' "$$d/p384_tshark.tsv"; \
	  p384_sig=$$(tshark -r "$$d/p384_live.pcap" -o "tls.keylog_file:$$d/p384_live.keys" -Y 'tls.handshake.sig_hash_alg' -T fields -e tls.handshake.sig_hash_alg | tr '\n' ','); \
	  echo "Pure-Omega P-384 QUIC loopback CertificateVerify sig_alg=$$p384_sig"; \
	  echo "$$p384_sig" | grep -qiE '(^|,)0x0*503(,|$$)'; \
	  py=""; \
	  for cand in "$(PYTHON)" /usr/bin/python3; do \
	    if command -v "$$cand" >/dev/null 2>&1 && "$$cand" -c "import aioquic" >/dev/null 2>&1; then py="$$cand"; break; fi; \
	  done; \
	  if [ -n "$$py" ]; then \
	    echo "=== Live pure-Omega QUIC v1 / HTTP/3 client <-> external aioquic HTTP/3 server over UDP ==="; \
	    openssl genpkey -algorithm ED25519 -out "$$d/ca.key" >/dev/null 2>&1; \
	    openssl req -new -x509 -key "$$d/ca.key" -out "$$d/ca.crt" -days 2 -subj "/CN=OmegaTestCA" >/dev/null 2>&1; \
	    openssl genpkey -algorithm ED25519 -out "$$d/leaf.key" >/dev/null 2>&1; \
	    openssl req -new -key "$$d/leaf.key" -out "$$d/leaf.csr" -subj "/CN=localhost" >/dev/null 2>&1; \
	    printf 'subjectAltName=DNS:localhost\n' > "$$d/ext.cnf"; \
	    openssl x509 -req -in "$$d/leaf.csr" -CA "$$d/ca.crt" -CAkey "$$d/ca.key" -CAcreateserial -out "$$d/leaf.crt" -days 2 -extfile "$$d/ext.cnf" >/dev/null 2>&1; \
	    ca_hex=$$(openssl pkey -in "$$d/ca.key" -pubout -outform DER 2>/dev/null | tail -c 32 | od -An -tx1 | tr -d ' \n'); \
	    now_unix=$$(date +%s); \
	    "$$py" tests/native_quic/aioquic_h3_server.py "$$d/leaf.crt" "$$d/leaf.key" "$$d/port" & \
	    srv_pid=$$!; \
	    trap 'kill $$srv_pid 2>/dev/null || true; rm -rf "$$d"' EXIT; \
	    for _ in $$(seq 1 50); do [ -s "$$d/port" ] && break; sleep 0.05; done; \
	    test -s "$$d/port"; \
	    srv_port=$$(cat "$$d/port"); \
	    (ulimit -s 3072; timeout 15 build/native_quic/native_quic --h3-peer "$$srv_port" "$$ca_hex" "$$now_unix" "$$d/h3.pcap" "$$d/h3.keys" </dev/null); \
	    wait "$$srv_pid" || true; \
	    test -s "$$d/h3.pcap" && test -s "$$d/h3.keys"; \
	    h3_data=$$(tshark -r "$$d/h3.pcap" -o "tls.keylog_file:$$d/h3.keys" -Y 'http3.data' -T fields -e http3.data | tr -d ':\n'); \
	    echo "TShark decrypted HTTP/3 DATA hex: $$h3_data"; \
	    want_hex=$$(printf 'hello-from-aioquic-to-pure-omega-quic\n' | od -An -tx1 | tr -d ' \n'); \
	    test "$$h3_data" = "$$want_hex"; \
	    echo "=== Adversarial check: untrusted CA pin MUST be refused against live aioquic server ==="; \
	    rm -f "$$d/port"; \
	    "$$py" tests/native_quic/aioquic_h3_server.py "$$d/leaf.crt" "$$d/leaf.key" "$$d/port" & \
	    srv_pid=$$!; \
	    for _ in $$(seq 1 50); do [ -s "$$d/port" ] && break; sleep 0.05; done; \
	    srv_port=$$(cat "$$d/port"); \
	    bad_hex="0000000000000000000000000000000000000000000000000000000000000000"; \
	    bad_status=0; \
	    (ulimit -s 3072; timeout 10 build/native_quic/native_quic --h3-peer "$$srv_port" "$$bad_hex" "$$now_unix" "$$d/bad.pcap" "$$d/bad.keys" </dev/null) || bad_status=$$?; \
	    kill "$$srv_pid" 2>/dev/null || true; wait "$$srv_pid" 2>/dev/null || true; \
	    echo "Untrusted CA refusal exit code: $$bad_status"; \
	    test "$$bad_status" -ne 0; \
	    echo "=== Live pure-Omega QUIC v1 / HTTP/3 client <-> aioquic (--retry --key-update) over UDP ==="; \
	    rm -f "$$d/port"; \
	    "$$py" tests/native_quic/aioquic_h3_server.py "$$d/leaf.crt" "$$d/leaf.key" "$$d/port" --retry --key-update & \
	    srv_pid=$$!; \
	    for _ in $$(seq 1 50); do [ -s "$$d/port" ] && break; sleep 0.05; done; \
	    test -s "$$d/port"; \
	    srv_port=$$(cat "$$d/port"); \
	    (ulimit -s 3072; timeout 15 build/native_quic/native_quic --h3-peer-retry-ku "$$srv_port" "$$ca_hex" "$$now_unix" "$$d/rku.pcap" "$$d/rku.keys" </dev/null); \
	    wait "$$srv_pid" || true; \
	    test -s "$$d/rku.pcap" && test -s "$$d/rku.keys"; \
	    retry_cnt=$$(tshark -r "$$d/rku.pcap" -Y 'quic.long.packet_type == 3' -T fields -e frame.number | wc -l); \
	    kp_vals=$$(tshark -r "$$d/rku.pcap" -o "tls.keylog_file:$$d/rku.keys" -Y 'quic.header_form == 0' -T fields -e quic.key_phase | sort -u | tr '\n' ','); \
	    rku_h3=$$(tshark -r "$$d/rku.pcap" -o "tls.keylog_file:$$d/rku.keys" -Y 'http3.data' -T fields -e http3.data | tr -d ':\n'); \
	    echo "TShark Retry count=$$retry_cnt, 1-RTT key phases=$$kp_vals, HTTP/3 DATA=$$rku_h3"; \
	    test "$$retry_cnt" -ge 1; \
	    echo "$$kp_vals" | grep -qiE '(^|,)(false|0)(,|$$)'; \
	    echo "$$kp_vals" | grep -qiE '(^|,)(true|1)(,|$$)'; \
	    test "$$rku_h3" = "$$want_hex"; \
	    echo "=== Live pure-Omega QUIC v2 -> Version Negotiation -> v1 / HTTP/3 <-> aioquic (--v1-only) over UDP ==="; \
	    rm -f "$$d/port"; \
	    "$$py" tests/native_quic/aioquic_h3_server.py "$$d/leaf.crt" "$$d/leaf.key" "$$d/port" --v1-only & \
	    srv_pid=$$!; \
	    for _ in $$(seq 1 50); do [ -s "$$d/port" ] && break; sleep 0.05; done; \
	    test -s "$$d/port"; \
	    srv_port=$$(cat "$$d/port"); \
	    (ulimit -s 3072; timeout 15 build/native_quic/native_quic --h3-peer-vn "$$srv_port" "$$ca_hex" "$$now_unix" "$$d/vn.pcap" "$$d/vn.keys" </dev/null); \
	    wait "$$srv_pid" || true; \
	    test -s "$$d/vn.pcap" && test -s "$$d/vn.keys"; \
	    vn_vers=$$(tshark -r "$$d/vn.pcap" -Y 'quic.version' -T fields -e quic.version | sort -u | tr '\n' ','); \
	    vn_h3=$$(tshark -r "$$d/vn.pcap" -o "tls.keylog_file:$$d/vn.keys" -Y 'http3.data' -T fields -e http3.data | tr -d ':\n'); \
	    echo "TShark VN versions=$$vn_vers, HTTP/3 DATA=$$vn_h3"; \
	    echo "$$vn_vers" | grep -qiE '(^|,)0x0+(,|$$)'; \
	    echo "$$vn_vers" | grep -qiE '(^|,)0x6b3343cf(,|$$)'; \
	    echo "$$vn_vers" | grep -qiE '(^|,)0x0*1(,|$$)'; \
	    test "$$vn_h3" = "$$want_hex"; \
	    echo "=== Live pure-Omega QUIC v2 -> VN -> v1 + Retry + Bidirectional Key Update <-> aioquic (--v1-only --retry --key-update) over UDP ==="; \
	    rm -f "$$d/port"; \
	    "$$py" tests/native_quic/aioquic_h3_server.py "$$d/leaf.crt" "$$d/leaf.key" "$$d/port" --v1-only --retry --key-update & \
	    srv_pid=$$!; \
	    for _ in $$(seq 1 50); do [ -s "$$d/port" ] && break; sleep 0.05; done; \
	    test -s "$$d/port"; \
	    srv_port=$$(cat "$$d/port"); \
	    (ulimit -s 3072; timeout 15 build/native_quic/native_quic --h3-peer-vn-retry-ku "$$srv_port" "$$ca_hex" "$$now_unix" "$$d/vnrku.pcap" "$$d/vnrku.keys" </dev/null); \
	    wait "$$srv_pid" || true; \
	    test -s "$$d/vnrku.pcap" && test -s "$$d/vnrku.keys"; \
	    vnrku_vers=$$(tshark -r "$$d/vnrku.pcap" -Y 'quic.version' -T fields -e quic.version | sort -u | tr '\n' ','); \
	    vnrku_retry=$$(tshark -r "$$d/vnrku.pcap" -Y 'quic.long.packet_type == 3' -T fields -e frame.number | wc -l); \
	    vnrku_kp=$$(tshark -r "$$d/vnrku.pcap" -o "tls.keylog_file:$$d/vnrku.keys" -Y 'quic.header_form == 0' -T fields -e quic.key_phase | sort -u | tr '\n' ','); \
	    vnrku_h3=$$(tshark -r "$$d/vnrku.pcap" -o "tls.keylog_file:$$d/vnrku.keys" -Y 'http3.data' -T fields -e http3.data | tr -d ':\n'); \
	    echo "TShark VN+Retry+KU versions=$$vnrku_vers, retry=$$vnrku_retry, kp=$$vnrku_kp, HTTP/3 DATA=$$vnrku_h3"; \
	    echo "$$vnrku_vers" | grep -qiE '(^|,)0x0+(,|$$)'; \
	    echo "$$vnrku_vers" | grep -qiE '(^|,)0x6b3343cf(,|$$)'; \
	    echo "$$vnrku_vers" | grep -qiE '(^|,)0x0*1(,|$$)'; \
	    test "$$vnrku_retry" -ge 1; \
	    echo "$$vnrku_kp" | grep -qiE '(^|,)(false|0)(,|$$)'; \
	    echo "$$vnrku_kp" | grep -qiE '(^|,)(true|1)(,|$$)'; \
	    test "$$vnrku_h3" = "$$want_hex"; \
	    echo "=== Live pure-Omega QUIC v1 / HTTP/3 0-RTT Early Data + TLS 1.3 NewSessionTicket Resumption <-> aioquic (--0rtt) over UDP ==="; \
	    rm -f "$$d/port"; \
	    "$$py" tests/native_quic/aioquic_h3_server.py "$$d/leaf.crt" "$$d/leaf.key" "$$d/port" --0rtt & \
	    srv_pid=$$!; \
	    for _ in $$(seq 1 50); do [ -s "$$d/port" ] && break; sleep 0.05; done; \
	    test -s "$$d/port"; \
	    srv_port=$$(cat "$$d/port"); \
	    (ulimit -s 3072; timeout 15 build/native_quic/native_quic --h3-peer-0rtt "$$srv_port" "$$ca_hex" "$$now_unix" "$$d/zrtt.pcap" "$$d/zrtt.keys" </dev/null); \
	    wait "$$srv_pid" || true; \
	    test -s "$$d/zrtt.pcap" && test -s "$$d/zrtt.keys"; \
	    zrtt_early=$$(tshark -r "$$d/zrtt.pcap" -Y 'quic.long.packet_type == 1' -T fields -e frame.number | wc -l); \
	    zrtt_psk_ext=$$(tshark -r "$$d/zrtt.pcap" -o "tls.keylog_file:$$d/zrtt.keys" -Y 'tls.handshake.extension.type == 41' -T fields -e frame.number | wc -l); \
	    zrtt_ed_ext=$$(tshark -r "$$d/zrtt.pcap" -o "tls.keylog_file:$$d/zrtt.keys" -Y 'tls.handshake.extension.type == 42' -T fields -e frame.number | wc -l); \
	    zrtt_certs=$$(tshark -r "$$d/zrtt.pcap" -o "tls.keylog_file:$$d/zrtt.keys" -Y 'tls.handshake.type == 11' -T fields -e frame.number | wc -l); \
	    zrtt_h3_cnt=$$(tshark -r "$$d/zrtt.pcap" -o "tls.keylog_file:$$d/zrtt.keys" -Y 'http3.data' -T fields -e http3.data | tr -d ':' | grep -cx "$$want_hex"); \
	    echo "TShark 0-RTT packets=$$zrtt_early, pre_shared_key exts=$$zrtt_psk_ext, early_data exts=$$zrtt_ed_ext, Certificate msgs=$$zrtt_certs, matched HTTP/3 DATA=$$zrtt_h3_cnt"; \
	    test "$$zrtt_early" -ge 2; \
	    test "$$zrtt_psk_ext" -ge 2; \
	    test "$$zrtt_ed_ext" -ge 2; \
	    test "$$zrtt_certs" -eq 1; \
	    test "$$zrtt_h3_cnt" -eq 2; \
	    echo "=== Live pure-Omega QUIC v1 / HTTP/3 client <-> external aioquic with 2-cert ECDSA P-256 chain (root -> intermediate -> leaf) ==="; \
	    openssl ecparam -name prime256v1 -genkey -noout -out "$$d/p256_ca.key" >/dev/null 2>&1; \
	    openssl req -new -x509 -key "$$d/p256_ca.key" -out "$$d/p256_ca.crt" -days 2 -subj "/CN=OmegaP256Root" -addext "basicConstraints=critical,CA:TRUE" >/dev/null 2>&1; \
	    openssl ecparam -name prime256v1 -genkey -noout -out "$$d/p256_inter.key" >/dev/null 2>&1; \
	    openssl req -new -key "$$d/p256_inter.key" -out "$$d/p256_inter.csr" -subj "/CN=OmegaP256Inter" >/dev/null 2>&1; \
	    printf 'basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n' > "$$d/inter.cnf"; \
	    openssl x509 -req -in "$$d/p256_inter.csr" -CA "$$d/p256_ca.crt" -CAkey "$$d/p256_ca.key" -CAcreateserial -out "$$d/p256_inter.crt" -days 2 -extfile "$$d/inter.cnf" >/dev/null 2>&1; \
	    openssl ecparam -name prime256v1 -genkey -noout -out "$$d/p256_leaf.key" >/dev/null 2>&1; \
	    openssl req -new -key "$$d/p256_leaf.key" -out "$$d/p256_leaf.csr" -subj "/CN=localhost" >/dev/null 2>&1; \
	    openssl x509 -req -in "$$d/p256_leaf.csr" -CA "$$d/p256_inter.crt" -CAkey "$$d/p256_inter.key" -CAcreateserial -out "$$d/p256_leaf.crt" -days 2 -extfile "$$d/ext.cnf" >/dev/null 2>&1; \
	    cat "$$d/p256_leaf.crt" "$$d/p256_inter.crt" > "$$d/p256_chain.crt"; \
	    now_unix=$$(date +%s); \
	    p256_ca_hex=$$(openssl pkey -in "$$d/p256_ca.key" -pubout -outform DER 2>/dev/null | tail -c 65 | od -An -tx1 | tr -d ' \n'); \
	    test "$${#p256_ca_hex}" -eq 130; \
	    openssl ecparam -name prime256v1 -genkey -noout -out "$$d/p256_wrong_ca.key" >/dev/null 2>&1; \
	    p256_wrong_hex=$$(openssl pkey -in "$$d/p256_wrong_ca.key" -pubout -outform DER 2>/dev/null | tail -c 65 | od -An -tx1 | tr -d ' \n'); \
	    rm -f "$$d/port"; \
	    "$$py" tests/native_quic/aioquic_h3_server.py "$$d/p256_chain.crt" "$$d/p256_leaf.key" "$$d/port" & \
	    srv_pid=$$!; \
	    for _ in $$(seq 1 50); do [ -s "$$d/port" ] && break; sleep 0.05; done; \
	    test -s "$$d/port"; \
	    srv_port=$$(cat "$$d/port"); \
	    (ulimit -s 3072; timeout 15 build/native_quic/native_quic --h3-peer-p256 "$$srv_port" "$$p256_ca_hex" "$$now_unix" "$$d/h3_p256.pcap" "$$d/h3_p256.keys" </dev/null); \
	    wait "$$srv_pid" || true; \
	    test -s "$$d/h3_p256.pcap" && test -s "$$d/h3_p256.keys"; \
	    h3_p256_data=$$(tshark -r "$$d/h3_p256.pcap" -o "tls.keylog_file:$$d/h3_p256.keys" -Y 'http3.data' -T fields -e http3.data | tr -d ':\n'); \
	    echo "TShark decrypted P-256 2-cert chain HTTP/3 DATA hex: $$h3_p256_data"; \
	    test "$$h3_p256_data" = "$$want_hex"; \
	    echo "=== Adversarial check: wrong P-256 CA pin MUST be refused against live aioquic 2-cert P-256 chain ==="; \
	    rm -f "$$d/port"; \
	    "$$py" tests/native_quic/aioquic_h3_server.py "$$d/p256_chain.crt" "$$d/p256_leaf.key" "$$d/port" & \
	    srv_pid=$$!; \
	    for _ in $$(seq 1 50); do [ -s "$$d/port" ] && break; sleep 0.05; done; \
	    srv_port=$$(cat "$$d/port"); \
	    bad_p256_status=0; \
	    (ulimit -s 3072; timeout 10 build/native_quic/native_quic --h3-peer-p256 "$$srv_port" "$$p256_wrong_hex" "$$now_unix" "$$d/bad_p256.pcap" "$$d/bad_p256.keys" </dev/null) || bad_p256_status=$$?; \
	    kill "$$srv_pid" 2>/dev/null || true; wait "$$srv_pid" 2>/dev/null || true; \
	    echo "Untrusted P-256 CA refusal exit code: $$bad_p256_status"; \
	    test "$$bad_p256_status" -ne 0; \
	    echo "=== Live pure-Omega QUIC v1 / HTTP/3 0-RTT Early Data + Resumption <-> aioquic (--0rtt) with 2-cert ECDSA P-256 chain ==="; \
	    rm -f "$$d/port"; \
	    "$$py" tests/native_quic/aioquic_h3_server.py "$$d/p256_chain.crt" "$$d/p256_leaf.key" "$$d/port" --0rtt & \
	    srv_pid=$$!; \
	    for _ in $$(seq 1 50); do [ -s "$$d/port" ] && break; sleep 0.05; done; \
	    test -s "$$d/port"; \
	    srv_port=$$(cat "$$d/port"); \
	    (ulimit -s 3072; timeout 15 build/native_quic/native_quic --h3-peer-0rtt-p256 "$$srv_port" "$$p256_ca_hex" "$$now_unix" "$$d/zrtt_p256.pcap" "$$d/zrtt_p256.keys" </dev/null); \
	    wait "$$srv_pid" || true; \
	    test -s "$$d/zrtt_p256.pcap" && test -s "$$d/zrtt_p256.keys"; \
	    zp_early=$$(tshark -r "$$d/zrtt_p256.pcap" -Y 'quic.long.packet_type == 1' -T fields -e frame.number | wc -l); \
	    zp_certs=$$(tshark -r "$$d/zrtt_p256.pcap" -o "tls.keylog_file:$$d/zrtt_p256.keys" -Y 'tls.handshake.type == 11' -T fields -e frame.number | wc -l); \
	    zp_h3_cnt=$$(tshark -r "$$d/zrtt_p256.pcap" -o "tls.keylog_file:$$d/zrtt_p256.keys" -Y 'http3.data' -T fields -e http3.data | tr -d ':' | grep -cx "$$want_hex"); \
	    echo "TShark P-256 0-RTT packets=$$zp_early, Certificate msgs=$$zp_certs, matched HTTP/3 DATA=$$zp_h3_cnt"; \
	    test "$$zp_early" -ge 2; \
	    test "$$zp_certs" -eq 1; \
	    test "$$zp_h3_cnt" -eq 2; \
	    echo "PURE-OMEGA QUIC v1/v2 / HTTP/3 LIVE EXTERNAL AIOQUIC INTEROP (ED25519 + 2-CERT ECDSA P-256 + VN + RETRY + KEY UPDATE + 0-RTT) + TSHARK PASSED!"; \
	  fi
