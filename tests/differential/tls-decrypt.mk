# Differential TLS 1.2/1.3 decryption checks against TShark using local
# OpenSSL and nginx peers (both --keylog FILE and PCAPNG --dsb).
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
OMEGA ?= omega
INSPECT ?= build/inspect/inspect
DECODED ?= build/decoded/inspect_decoded
TSHARK ?= tshark
EDITCAP ?= editcap
D := build/differential/tls-decrypt
.PHONY: check
check:
	mkdir -p $(D)
	test -x $(DECODED) || timeout 180 $(OMEGA) build --build-dir build/decoded tools/inspect/decoded.omg </dev/null
	test -x $(INSPECT) || timeout 180 $(OMEGA) build --build-dir build/inspect tools/inspect/build.omg </dev/null
	dir=$$(mktemp -d $(D)/run.XXXXXXXX); \
	trap 'rm -rf "$$dir"' EXIT; \
	python3 tests/differential/tls_decrypt_gen.py "$$dir"; \
	for pair in \
	    tls13_aes128:772:4865:TLS_AES_128_GCM_SHA256:/aes128 \
	    tls13_aes256:772:4866:TLS_AES_256_GCM_SHA384:/aes256 \
	    tls13_chacha:772:4867:TLS_CHACHA20_POLY1305_SHA256:/chacha \
	    tls12_aes128:771:49199:TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:/tls12a \
	    tls12_aes256:771:49200:TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:/tls12b \
	    tls12_chacha:771:52392:TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:/tls12c; do \
	  IFS=: read -r name ver suite cname uri <<<"$$pair"; \
	  (ulimit -s 3072; timeout 10 $(DECODED) "$$dir/$$name.pcap" --follow 1 --tls --keylog "$$dir/$$name.keys") >"$$dir/$$name.jsonl"; \
	  jq -es "last | .kind==\"tls_decrypted_summary\" and .tls_version==$$ver and .cipher_suite==$$suite and .cipher==\"$$cname\" and .status==\"ok\" and .client_bytes>0 and .server_bytes>0" "$$dir/$$name.jsonl"; \
	  timeout 10 $(DECODED) "$$dir/$$name.pcap" --follow 1 --tls --keylog "$$dir/$$name.keys" --raw-a >"$$dir/$$name.a"; \
	  timeout 10 $(DECODED) "$$dir/$$name.pcap" --follow 1 --tls --keylog "$$dir/$$name.keys" --raw-b >"$$dir/$$name.b"; \
	  grep -Fq "GET $$uri HTTP/1.0" "$$dir/$$name.a"; \
	  $(EDITCAP) --inject-secrets tls,"$$dir/$$name.keys" "$$dir/$$name.pcap" "$$dir/$$name.dsb.pcapng"; \
	  timeout 10 $(DECODED) "$$dir/$$name.dsb.pcapng" --follow 1 --tls --dsb --raw-a | cmp - "$$dir/$$name.a"; \
	  timeout 10 $(DECODED) "$$dir/$$name.dsb.pcapng" --follow 1 --tls --dsb --raw-b | cmp - "$$dir/$$name.b"; \
	  tshark_uri=$$(timeout 15 $(TSHARK) -n -r "$$dir/$$name.dsb.pcapng" -Y http.request -T fields -e http.request.uri); \
	  test "$$tshark_uri" = "$$uri"; \
	done; \
	for name in nginx_h1_tls13 nginx_h1_tls12; do \
	  $(EDITCAP) --inject-secrets tls,"$$dir/$$name.keys" "$$dir/$$name.pcap" "$$dir/$$name.dsb.pcapng"; \
	  timeout 10 $(DECODED) "$$dir/$$name.dsb.pcapng" --follow 1 --tls --dsb --raw-b >"$$dir/$$name.b"; \
	  grep -Fq 'decrypted-from-nginx-tls' "$$dir/$$name.b"; \
	  timeout 10 $(DECODED) "$$dir/$$name.dsb.pcapng" --follow 1 --tls --dsb --http >"$$dir/$$name.http.jsonl"; \
	  jq -es 'any(.[]; .kind=="http" and .from=="a" and .method=="GET") and any(.[]; .kind=="http" and .from=="b" and .status_code==200)' "$$dir/$$name.http.jsonl"; \
	  tshark_code=$$(timeout 15 $(TSHARK) -n -r "$$dir/$$name.dsb.pcapng" -Y http.response -T fields -e http.response.code); \
	  test "$$tshark_code" = "200"; \
	done; \
	$(EDITCAP) --inject-secrets tls,"$$dir/nginx_h2_tls13.keys" "$$dir/nginx_h2_tls13.pcap" "$$dir/nginx_h2_tls13.dsb.pcapng"; \
	timeout 10 $(DECODED) "$$dir/nginx_h2_tls13.dsb.pcapng" --follow 1 --tls --dsb >"$$dir/h2.summary.jsonl"; \
	jq -es 'last | .kind=="tls_decrypted_summary" and .tls_version==772 and .alpn=="h2" and .status=="ok"' "$$dir/h2.summary.jsonl"; \
	timeout 10 $(DECODED) "$$dir/nginx_h2_tls13.dsb.pcapng" --follow 1 --tls --dsb --http2 >"$$dir/h2.frames.jsonl"; \
	jq -es 'any(.[]; .kind=="http2" and .from=="a" and .frame_type==1) and any(.[]; .kind=="http2" and .from=="b" and .frame_type==0 and .payload==25)' "$$dir/h2.frames.jsonl"; \
	tshark_h2_status=$$(timeout 15 $(TSHARK) -n -r "$$dir/nginx_h2_tls13.dsb.pcapng" -Y 'http2.headers.status' -T fields -e http2.headers.status); \
	test "$$tshark_h2_status" = "200"; \
	reject() { local want="$$1"; shift; local status=0; "$$@" >"$$dir/out" 2>"$$dir/err" || status=$$?; test "$$status" = "$$want"; test ! -s "$$dir/out"; }; \
	reject 15 timeout 10 $(INSPECT) "$$dir/nginx_h1_tls13.pcap" --follow 1 --tls --keylog "$$dir/nginx_h1_tls13.keys"; \
	reject 15 timeout 10 $(INSPECT) "$$dir/nginx_h1_tls13.dsb.pcapng" --follow 1 --tls --dsb; \
	reject 19 timeout 10 $(DECODED) "$$dir/nginx_h1_tls13.pcap" --follow 1 --tls --keylog "$$dir/nginx_h1_tls12.keys" --raw-b; \
	reject 19 timeout 10 $(DECODED) "$$dir/nginx_h1_tls13.pcap" --follow 1 --tls --dsb --raw-b; \
	reject 19 timeout 10 $(DECODED) "$$dir/tampered_tls13.pcap" --follow 1 --tls --keylog "$$dir/nginx_h1_tls13.keys" --raw-b; \
	reject 19 timeout 10 $(DECODED) "$$dir/tampered_tls12.pcap" --follow 1 --tls --keylog "$$dir/nginx_h1_tls12.keys" --raw-b; \
	reject 3 timeout 10 $(DECODED) "$$dir/nginx_h1_tls13.pcap" --follow 1 --tls --keylog "$$dir/missing.keys"; \
	reject 2 timeout 10 $(DECODED) "$$dir/nginx_h1_tls13.pcap" --follow 1 --tls --keylog; \
	reject 2 timeout 10 $(DECODED) "$$dir/nginx_h1_tls13.pcap" --follow 1 --tls --dsb --unknown; \
	reject 2 timeout 10 $(DECODED) "$$dir/nginx_h1_tls13.pcap" --follow 1 --tls --dsb --http extra
