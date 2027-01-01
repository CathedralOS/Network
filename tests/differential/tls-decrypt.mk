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
	for pair in \
	    nginx_h1_tls13_obj:http_object:--http \
	    nginx_h1_tls12_obj:http_object:--http \
	    nginx_h2_tls13_obj:http2_object:--http2; do \
	  IFS=: read -r name want_kind proto_flag <<<"$$pair"; \
	  $(EDITCAP) --inject-secrets tls,"$$dir/$$name.keys" "$$dir/$$name.pcap" "$$dir/$$name.dsb.pcapng"; \
	  (ulimit -s 3072; timeout 10 $(DECODED) "$$dir/$$name.dsb.pcapng" --follow 1 --tls --dsb --objects) >"$$dir/$$name.objs.jsonl"; \
	  (ulimit -s 3072; timeout 10 $(DECODED) "$$dir/$$name.pcap" --follow 1 --tls --keylog "$$dir/$$name.keys" "$$proto_flag" --objects) >"$$dir/$$name.objs.kl.jsonl"; \
	  cmp "$$dir/$$name.objs.jsonl" "$$dir/$$name.objs.kl.jsonl"; \
	  jq -es "length==2 and .[0].kind==\"$$want_kind\" and .[0].number==1 and .[0].status==200 and .[0].length==25 and .[1].kind==\"$$want_kind\" and .[1].number==2 and .[1].status==200 and .[1].content_encoding==\"gzip\" and .[1].length>0 and .[1].length<637" "$$dir/$$name.objs.jsonl"; \
	  (ulimit -s 3072; timeout 10 $(DECODED) "$$dir/$$name.dsb.pcapng" --follow 1 --tls --dsb --object 1) >"$$dir/$$name.obj1.bin"; \
	  cmp "$$dir/www/hello.txt" "$$dir/$$name.obj1.bin"; \
	  (ulimit -s 3072; timeout 10 $(DECODED) "$$dir/$$name.dsb.pcapng" --follow 1 --tls --dsb --object 2) >"$$dir/$$name.obj2.gz"; \
	  gzip -dc "$$dir/$$name.obj2.gz" | cmp - "$$dir/www/compressed.txt"; \
	  (ulimit -s 3072; timeout 10 $(DECODED) "$$dir/$$name.dsb.pcapng" --follow 1 --tls --dsb --decoded 2) >"$$dir/$$name.obj2.dec"; \
	  cmp "$$dir/www/compressed.txt" "$$dir/$$name.obj2.dec"; \
	  (ulimit -s 3072; timeout 10 $(DECODED) "$$dir/$$name.pcap" --follow 1 --tls --keylog "$$dir/$$name.keys" "$$proto_flag" --decoded 2) | cmp - "$$dir/www/compressed.txt"; \
	  if [ "$$want_kind" = "http_object" ]; then \
	    tshark_dec=$$(timeout 15 $(TSHARK) -n -r "$$dir/$$name.dsb.pcapng" -Y 'http.response.code==200' -T fields -e http.file_data | tail -n 1); \
	    python3 -c 'import sys; want=open(sys.argv[1],"rb").read(); got=bytes.fromhex(sys.argv[2].replace(":","")); assert got==want, (len(got), len(want))' "$$dir/www/compressed.txt" "$$tshark_dec"; \
	  else \
	    tshark_h2_dec=$$(timeout 15 $(TSHARK) -n -r "$$dir/$$name.dsb.pcapng" -Y 'http2.data.data' -T fields -e http2.data.data | tail -n 1); \
	    python3 -c 'import gzip, sys; want=open(sys.argv[1],"rb").read(); raw=bytes.fromhex(sys.argv[2].replace(":","")); got=gzip.decompress(raw) if raw[:2]==b"\x1f\x8b" else raw; assert got==want, (len(got), len(want))' "$$dir/www/compressed.txt" "$$tshark_h2_dec"; \
	  fi; \
	done; \
	for pair in \
	    nginx_h1_tls13_large:http_object:--http \
	    nginx_h2_tls13_large:http2_object:--http2; do \
	  IFS=: read -r name want_kind proto_flag <<<"$$pair"; \
	  $(EDITCAP) --inject-secrets tls,"$$dir/$$name.keys" "$$dir/$$name.pcap" "$$dir/$$name.dsb.pcapng"; \
	  (ulimit -s 3072; timeout 20 $(DECODED) "$$dir/$$name.dsb.pcapng" --follow 1 --tls --dsb) >"$$dir/$$name.rec.jsonl"; \
	  jq -es 'last | .kind=="tls_decrypted_summary" and .tls_version==772 and .server_bytes>1500000 and .status=="ok"' "$$dir/$$name.rec.jsonl"; \
	  (ulimit -s 3072; timeout 20 $(DECODED) "$$dir/$$name.dsb.pcapng" --follow 1 --tls --dsb --raw-b) >"$$dir/$$name.rawb"; \
	  test $$(wc -c < "$$dir/$$name.rawb") -gt 1500000; \
	  (ulimit -s 3072; timeout 20 $(DECODED) "$$dir/$$name.dsb.pcapng" --follow 1 --tls --dsb --objects) >"$$dir/$$name.objs.jsonl"; \
	  (ulimit -s 3072; timeout 20 $(DECODED) "$$dir/$$name.pcap" --follow 1 --tls --keylog "$$dir/$$name.keys" "$$proto_flag" --objects) >"$$dir/$$name.objs.kl.jsonl"; \
	  cmp "$$dir/$$name.objs.jsonl" "$$dir/$$name.objs.kl.jsonl"; \
	  jq -es "length==2 and .[0].kind==\"$$want_kind\" and .[0].number==1 and .[0].status==200 and .[0].length==1310720 and .[1].kind==\"$$want_kind\" and .[1].number==2 and .[1].status==200 and .[1].content_encoding==\"gzip\" and .[1].length>262144" "$$dir/$$name.objs.jsonl"; \
	  (ulimit -s 3072; timeout 20 $(DECODED) "$$dir/$$name.dsb.pcapng" --follow 1 --tls --dsb --object 1) >"$$dir/$$name.obj1.bin"; \
	  cmp "$$dir/www/large.bin" "$$dir/$$name.obj1.bin"; \
	  (ulimit -s 3072; timeout 20 $(DECODED) "$$dir/$$name.dsb.pcapng" --follow 1 --tls --dsb --object 2) >"$$dir/$$name.obj2.gz"; \
	  gzip -dc "$$dir/$$name.obj2.gz" | cmp - "$$dir/www/large_gzip.txt"; \
	  (ulimit -s 3072; timeout 20 $(DECODED) "$$dir/$$name.dsb.pcapng" --follow 1 --tls --dsb --decoded 2) >"$$dir/$$name.obj2.dec"; \
	  cmp "$$dir/www/large_gzip.txt" "$$dir/$$name.obj2.dec"; \
	  (ulimit -s 3072; timeout 20 $(DECODED) "$$dir/$$name.pcap" --follow 1 --tls --keylog "$$dir/$$name.keys" "$$proto_flag" --decoded 2) | cmp - "$$dir/www/large_gzip.txt"; \
	  if [ "$$want_kind" = "http_object" ]; then \
	    tshark_codes=$$(timeout 20 $(TSHARK) -n -r "$$dir/$$name.dsb.pcapng" -Y 'http.response.code' -T fields -e http.response.code | paste -sd, -); \
	    test "$$tshark_codes" = "200,200"; \
	  else \
	    tshark_codes=$$(timeout 20 $(TSHARK) -n -r "$$dir/$$name.dsb.pcapng" -Y 'http2.headers.status' -T fields -e http2.headers.status | paste -sd, -); \
	    test "$$tshark_codes" = "200,200"; \
	  fi; \
	done; \
	reject() { local want="$$1"; shift; local status=0; "$$@" >"$$dir/out" 2>"$$dir/err" || status=$$?; test "$$status" = "$$want"; test ! -s "$$dir/out"; }; \
	reject 15 timeout 10 $(INSPECT) "$$dir/nginx_h1_tls13.pcap" --follow 1 --tls --keylog "$$dir/nginx_h1_tls13.keys"; \
	reject 15 timeout 10 $(INSPECT) "$$dir/nginx_h1_tls13.dsb.pcapng" --follow 1 --tls --dsb; \
	reject 15 timeout 10 $(INSPECT) "$$dir/nginx_h1_tls13_obj.dsb.pcapng" --follow 1 --tls --dsb --objects; \
	reject 15 timeout 10 $(INSPECT) "$$dir/nginx_h1_tls13_obj.dsb.pcapng" --follow 1 --tls --dsb --decoded 2; \
	reject 11 timeout 10 $(DECODED) "$$dir/nginx_h1_tls13_obj.dsb.pcapng" --follow 1 --tls --dsb --object 99; \
	reject 11 timeout 10 $(DECODED) "$$dir/nginx_h2_tls13_obj.dsb.pcapng" --follow 1 --tls --dsb --decoded 99; \
	reject 11 timeout 20 $(DECODED) "$$dir/nginx_h1_tls13_large.dsb.pcapng" --follow 1 --tls --dsb --object 99; \
	reject 11 timeout 20 $(DECODED) "$$dir/nginx_h2_tls13_large.dsb.pcapng" --follow 1 --tls --dsb --decoded 99; \
	reject 19 timeout 10 $(DECODED) "$$dir/nginx_h1_tls13.pcap" --follow 1 --tls --keylog "$$dir/nginx_h1_tls12.keys" --raw-b; \
	reject 19 timeout 10 $(DECODED) "$$dir/nginx_h1_tls13.pcap" --follow 1 --tls --dsb --raw-b; \
	reject 19 timeout 10 $(DECODED) "$$dir/nginx_h1_tls13_obj.pcap" --follow 1 --tls --dsb --objects; \
	reject 19 timeout 10 $(DECODED) "$$dir/tampered_tls13.pcap" --follow 1 --tls --keylog "$$dir/nginx_h1_tls13.keys" --raw-b; \
	reject 19 timeout 10 $(DECODED) "$$dir/tampered_tls13.pcap" --follow 1 --tls --keylog "$$dir/nginx_h1_tls13.keys" --decoded 1; \
	reject 19 timeout 10 $(DECODED) "$$dir/tampered_tls12.pcap" --follow 1 --tls --keylog "$$dir/nginx_h1_tls12.keys" --raw-b; \
	reject 19 timeout 20 $(DECODED) "$$dir/tampered_tls13_large.pcap" --follow 1 --tls --keylog "$$dir/nginx_h1_tls13_large.keys" --raw-b; \
	reject 19 timeout 20 $(DECODED) "$$dir/tampered_tls13_large.pcap" --follow 1 --tls --keylog "$$dir/nginx_h1_tls13_large.keys" --objects; \
	reject 19 timeout 20 $(DECODED) "$$dir/tampered_tls13_large.pcap" --follow 1 --tls --keylog "$$dir/nginx_h1_tls13_large.keys" --object 1; \
	reject 19 timeout 20 $(DECODED) "$$dir/tampered_tls13_large.pcap" --follow 1 --tls --keylog "$$dir/nginx_h1_tls13_large.keys" --decoded 2; \
	reject 3 timeout 10 $(DECODED) "$$dir/nginx_h1_tls13.pcap" --follow 1 --tls --keylog "$$dir/missing.keys"; \
	reject 2 timeout 10 $(DECODED) "$$dir/nginx_h1_tls13.pcap" --follow 1 --tls --keylog; \
	reject 2 timeout 10 $(DECODED) "$$dir/nginx_h1_tls13.pcap" --follow 1 --tls --dsb --unknown; \
	reject 2 timeout 10 $(DECODED) "$$dir/nginx_h1_tls13.pcap" --follow 1 --tls --dsb --http extra; \
	reject 2 timeout 10 $(DECODED) "$$dir/nginx_h1_tls13_obj.dsb.pcapng" --follow 1 --tls --dsb --object 0; \
	reject 2 timeout 10 $(DECODED) "$$dir/nginx_h1_tls13_obj.dsb.pcapng" --follow 1 --tls --dsb --decoded 0; \
	reject 2 timeout 10 $(DECODED) "$$dir/nginx_h1_tls13_obj.dsb.pcapng" --follow 1 --tls --dsb --mqtt --objects; \
	reject 2 timeout 10 $(DECODED) "$$dir/nginx_h1_tls13_obj.dsb.pcapng" --follow 1 --tls --dsb --objects extra
