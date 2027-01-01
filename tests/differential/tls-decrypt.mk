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
	$(EDITCAP) --inject-secrets tls,"$$dir/tls13_multi_resume.keys" "$$dir/tls13_multi_resume.pcap" "$$dir/tls13_multi_resume.dsb.pcapng"; \
	conn2_first=$$(cat "$$dir/tls13_multi_resume.meta"); \
	(ulimit -s 3072; timeout 10 $(DECODED) "$$dir/tls13_multi_resume.dsb.pcapng" --follow 1 --tls --dsb) >"$$dir/res1.jsonl"; \
	jq -es 'last | .kind=="tls_decrypted_summary" and .tls_version==772 and .resumed==false and .early_data==false and .early_bytes==0 and .status=="ok"' "$$dir/res1.jsonl"; \
	(ulimit -s 3072; timeout 10 $(DECODED) "$$dir/tls13_multi_resume.dsb.pcapng" --follow 1 --tls --dsb --raw-a) >"$$dir/res1.a"; \
	(ulimit -s 3072; timeout 10 $(DECODED) "$$dir/tls13_multi_resume.dsb.pcapng" --follow 1 --tls --dsb --raw-b) >"$$dir/res1.b"; \
	grep -Fq "CONN1-FULL-HANDSHAKE" "$$dir/res1.a"; \
	grep -Fq "SRV-REPLY-CONN1" "$$dir/res1.b"; \
	(ulimit -s 3072; timeout 10 $(DECODED) "$$dir/tls13_multi_resume.dsb.pcapng" --follow "$$conn2_first" --tls --dsb) >"$$dir/res2.jsonl"; \
	jq -es 'any(.[]; .kind=="tls_decrypted" and .epoch=="early") and (last | .kind=="tls_decrypted_summary" and .tls_version==772 and .resumed==true and .early_data==true and .early_bytes>0 and .status=="ok")' "$$dir/res2.jsonl"; \
	(ulimit -s 3072; timeout 10 $(DECODED) "$$dir/tls13_multi_resume.dsb.pcapng" --follow "$$conn2_first" --tls --dsb --raw-a) >"$$dir/res2.a"; \
	(ulimit -s 3072; timeout 10 $(DECODED) "$$dir/tls13_multi_resume.pcap" --follow "$$conn2_first" --tls --keylog "$$dir/tls13_multi_resume.keys" --raw-a) | cmp - "$$dir/res2.a"; \
	(ulimit -s 3072; timeout 10 $(DECODED) "$$dir/tls13_multi_resume.dsb.pcapng" --follow "$$conn2_first" --tls --dsb --raw-b) >"$$dir/res2.b"; \
	grep -Fq "GET /conn2-early HTTP/1.0" "$$dir/res2.a"; \
	grep -Fq "CONN2-1RTT-AFTER-EARLY" "$$dir/res2.a"; \
	grep -Fq "SRV-REPLY-CONN2-RESUMED" "$$dir/res2.b"; \
	tshark_res_certs=$$(timeout 15 $(TSHARK) -n -r "$$dir/tls13_multi_resume.dsb.pcapng" -Y 'tls.handshake.type==11' -T fields -e tls.handshake.type | tr ',' '\n' | grep -c '^11$$'); \
	test "$$tshark_res_certs" = "1"; \
	tshark_res_psk=$$(timeout 15 $(TSHARK) -n -r "$$dir/tls13_multi_resume.dsb.pcapng" -Y 'tls.handshake.extension.type==41' -T fields -e tls.handshake.extension.type | tr ',' '\n' | grep -c '^41$$'); \
	test "$$tshark_res_psk" -ge 2; \
	tshark_res_ed=$$(timeout 15 $(TSHARK) -n -r "$$dir/tls13_multi_resume.dsb.pcapng" -Y 'tls.handshake.extension.type==42' -T fields -e tls.handshake.extension.type | tr ',' '\n' | grep -c '^42$$'); \
	test "$$tshark_res_ed" -ge 2; \
	for pair in \
	    dtls12_aes128:65277:49199:TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:DTLS12-AES128-HELLO:SRV-DTLS12-AES128-OK \
	    dtls12_aes256:65277:49200:TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:DTLS12-AES256-HELLO:SRV-DTLS12-AES256-OK \
	    dtls12_chacha:65277:52392:TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:DTLS12-CHACHA-HELLO:SRV-DTLS12-CHACHA-OK; do \
	  IFS=: read -r name ver suite cname want_a want_b <<<"$$pair"; \
	  $(EDITCAP) --inject-secrets tls,"$$dir/$$name.keys" "$$dir/$$name.pcap" "$$dir/$$name.dsb.pcapng"; \
	  (ulimit -s 3072; timeout 10 $(DECODED) "$$dir/$$name.pcap" --decode dtls 4433 --decrypt --keylog "$$dir/$$name.keys") >"$$dir/$$name.jsonl"; \
	  jq -es "last | .kind==\"dtls_decrypted_summary\" and .connections==1 and .dtls_version==$$ver and .cipher_suite==$$suite and .cipher==\"$$cname\" and .client_records>0 and .server_records>0 and .client_bytes>0 and .server_bytes>0 and .status==\"ok\"" "$$dir/$$name.jsonl"; \
	  (ulimit -s 3072; timeout 10 $(DECODED) "$$dir/$$name.pcap" --decode dtls 4433 --decrypt --keylog "$$dir/$$name.keys" --raw-a) >"$$dir/$$name.a"; \
	  (ulimit -s 3072; timeout 10 $(DECODED) "$$dir/$$name.pcap" --decode dtls 4433 --decrypt --keylog "$$dir/$$name.keys" --raw-b) >"$$dir/$$name.b"; \
	  (ulimit -s 3072; timeout 10 $(DECODED) "$$dir/$$name.dsb.pcapng" --decode dtls 4433 --decrypt --dsb --raw-a) | cmp - "$$dir/$$name.a"; \
	  (ulimit -s 3072; timeout 10 $(DECODED) "$$dir/$$name.dsb.pcapng" --decode dtls 4433 --decrypt --dsb --raw-b) | cmp - "$$dir/$$name.b"; \
	  grep -Fq "$$want_a" "$$dir/$$name.a"; \
	  grep -Fq "$$want_b" "$$dir/$$name.b"; \
	  if [ "$$name" != "dtls12_chacha" ]; then \
	    tshark_dtls_app=$$(timeout 15 $(TSHARK) -n -r "$$dir/$$name.dsb.pcapng" -Y 'dtls.record.content_type==23' -T fields -e data.data | tr -d ':\n'); \
	    python3 -c 'import sys; h=bytes.fromhex(sys.argv[1]); assert sys.argv[2].encode() in h and sys.argv[3].encode() in h, h' "$$tshark_dtls_app" "$$want_a" "$$want_b"; \
	  else \
	    tshark_cc=$$(timeout 15 $(TSHARK) -n -r "$$dir/$$name.dsb.pcapng" -Y 'dtls.handshake.ciphersuite==0xcca8' -T fields -e frame.number | wc -l); \
	    test "$$tshark_cc" -ge 1; \
	  fi; \
	done; \
	for pair in \
	    dtls13_aes128:65276:4865:0x1301:TLS_AES_128_GCM_SHA256 \
	    dtls13_chacha:65276:4867:0x1303:TLS_CHACHA20_POLY1305_SHA256; do \
	  IFS=: read -r name ver suite suite_hex cname <<<"$$pair"; \
	  $(EDITCAP) --inject-secrets tls,"$$dir/$$name.keys" "$$dir/$$name.pcap" "$$dir/$$name.dsb.pcapng"; \
	  (ulimit -s 3072; timeout 10 $(DECODED) "$$dir/$$name.dsb.pcapng" --decode dtls 4433 --decrypt --dsb) >"$$dir/$$name.jsonl"; \
	  jq -es "any(.[]; .kind==\"dtls_decrypted\" and .epoch==1 and .content_type==23) and any(.[]; .kind==\"dtls_decrypted\" and .epoch==2 and .content_type==22) and any(.[]; .kind==\"dtls_decrypted\" and .epoch==3 and .content_type==23) and any(.[]; .kind==\"dtls_decrypted\" and .epoch==4 and .content_type==23) and (last | .kind==\"dtls_decrypted_summary\" and .connections==1 and .dtls_version==$$ver and .cipher_suite==$$suite and .cipher==\"$$cname\" and .early_records==1 and .resumed==true and .status==\"ok\")" "$$dir/$$name.jsonl"; \
	  (ulimit -s 3072; timeout 10 $(DECODED) "$$dir/$$name.dsb.pcapng" --decode dtls 4433 --decrypt --dsb --raw-a) >"$$dir/$$name.a"; \
	  (ulimit -s 3072; timeout 10 $(DECODED) "$$dir/$$name.pcap" --decode dtls 4433 --decrypt --keylog "$$dir/$$name.keys" --raw-a) | cmp - "$$dir/$$name.a"; \
	  (ulimit -s 3072; timeout 10 $(DECODED) "$$dir/$$name.dsb.pcapng" --decode dtls 4433 --decrypt --dsb --raw-b) >"$$dir/$$name.b"; \
	  (ulimit -s 3072; timeout 10 $(DECODED) "$$dir/$$name.pcap" --decode dtls 4433 --decrypt --keylog "$$dir/$$name.keys" --raw-b) | cmp - "$$dir/$$name.b"; \
	  grep -Fq "DTLS13-EARLY-0RTT" "$$dir/$$name.a"; \
	  grep -Fq "DTLS13-CLIENT-APP-GEN0" "$$dir/$$name.a"; \
	  grep -Fq "DTLS13-CLIENT-APP-EPOCH4" "$$dir/$$name.a"; \
	  grep -Fq "DTLS13-SERVER-APP-GEN0" "$$dir/$$name.b"; \
	  tshark_dtls13_sh=$$(timeout 15 $(TSHARK) -n -r "$$dir/$$name.dsb.pcapng" -Y "dtls.handshake.type==2 and dtls.handshake.ciphersuite==$$suite_hex and dtls.handshake.extension.type==43 and dtls.handshake.extension.type==41" -T fields -e frame.number); \
	  test "$$tshark_dtls13_sh" = "2"; \
	done; \
	for pair in \
	    dtls12_cid_aes128:65277:49199:TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 \
	    dtls12_cid_chacha:65277:52392:TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256; do \
	  IFS=: read -r name ver suite cname <<<"$$pair"; \
	  $(EDITCAP) --inject-secrets tls,"$$dir/$$name.keys" "$$dir/$$name.pcap" "$$dir/$$name.dsb.pcapng"; \
	  (ulimit -s 3072; timeout 10 $(DECODED) "$$dir/$$name.dsb.pcapng" --decode dtls 4433 --decrypt --dsb) >"$$dir/$$name.jsonl"; \
	  jq -es "any(.[]; .kind==\"dtls_decrypted\" and .from==\"a\" and .cid==\"5152535455565758\") and any(.[]; .kind==\"dtls_decrypted\" and .from==\"b\" and .cid==\"c1c2c3c4c5c6c7c8\") and (last | .kind==\"dtls_decrypted_summary\" and .connections==1 and .dtls_version==$$ver and .cipher_suite==$$suite and .cipher==\"$$cname\" and .client_records==2 and .server_records==2 and .cid_records==4 and .status==\"ok\")" "$$dir/$$name.jsonl"; \
	  (ulimit -s 3072; timeout 10 $(DECODED) "$$dir/$$name.dsb.pcapng" --decode dtls 4433 --decrypt --dsb --raw-a) >"$$dir/$$name.a"; \
	  (ulimit -s 3072; timeout 10 $(DECODED) "$$dir/$$name.pcap" --decode dtls 4433 --decrypt --keylog "$$dir/$$name.keys" --raw-a) | cmp - "$$dir/$$name.a"; \
	  (ulimit -s 3072; timeout 10 $(DECODED) "$$dir/$$name.dsb.pcapng" --decode dtls 4433 --decrypt --dsb --raw-b) >"$$dir/$$name.b"; \
	  (ulimit -s 3072; timeout 10 $(DECODED) "$$dir/$$name.pcap" --decode dtls 4433 --decrypt --keylog "$$dir/$$name.keys" --raw-b) | cmp - "$$dir/$$name.b"; \
	  grep -Fq "DTLS12-CID-PRE-MIGRATION" "$$dir/$$name.a"; \
	  grep -Fq "DTLS12-CID-POST-NAT-MIGRATION" "$$dir/$$name.a"; \
	  grep -Fq "SRV-DTLS12-CID-PRE-MIGRATION" "$$dir/$$name.b"; \
	  grep -Fq "SRV-DTLS12-CID-POST-NAT-MIGRATION" "$$dir/$$name.b"; \
	  tshark_cid_exts=$$(timeout 15 $(TSHARK) -n -r "$$dir/$$name.dsb.pcapng" -Y 'dtls.handshake.extension.type==54' -T fields -e frame.number | wc -l); \
	  test "$$tshark_cid_exts" = "2"; \
	  tshark_cids=$$(timeout 15 $(TSHARK) -n -r "$$dir/$$name.dsb.pcapng" -Y 'dtls.record.connection_id' -T fields -e dtls.record.connection_id | tr -d ':' | paste -sd, -); \
	  test "$$tshark_cids" = "5152535455565758,c1c2c3c4c5c6c7c8,5152535455565758,c1c2c3c4c5c6c7c8"; \
	  if [ "$$name" = "dtls12_cid_aes128" ]; then \
	    tshark_cid_app=$$(timeout 15 $(TSHARK) -n -r "$$dir/$$name.dsb.pcapng" -Y 'dtls.record.connection_id' -T fields -e data.data | tr -d ':\n'); \
	    python3 -c 'import sys; h=bytes.fromhex(sys.argv[1]); assert b"DTLS12-CID-PRE-MIGRATION" in h and b"SRV-DTLS12-CID-PRE-MIGRATION" in h and b"DTLS12-CID-POST-NAT-MIGRATION" in h and b"SRV-DTLS12-CID-POST-NAT-MIGRATION" in h, h' "$$tshark_cid_app"; \
	  fi; \
	done; \
	for pair in \
	    dtls13_cid_aes128:65276:4865:0x1301:TLS_AES_128_GCM_SHA256 \
	    dtls13_cid_chacha:65276:4867:0x1303:TLS_CHACHA20_POLY1305_SHA256; do \
	  IFS=: read -r name ver suite suite_hex cname <<<"$$pair"; \
	  $(EDITCAP) --inject-secrets tls,"$$dir/$$name.keys" "$$dir/$$name.pcap" "$$dir/$$name.dsb.pcapng"; \
	  (ulimit -s 3072; timeout 10 $(DECODED) "$$dir/$$name.dsb.pcapng" --decode dtls 4433 --decrypt --dsb) >"$$dir/$$name.jsonl"; \
	  jq -es "any(.[]; .kind==\"dtls_decrypted\" and .epoch==2 and .content_type==22 and .cid==\"d1d2d3d4d5d6d7d8\") and any(.[]; .kind==\"dtls_decrypted\" and .epoch==3 and .from==\"a\" and .cid==\"6162636465666768\") and any(.[]; .kind==\"dtls_decrypted\" and .epoch==4 and .from==\"a\" and .cid==\"6162636465666768\") and (last | .kind==\"dtls_decrypted_summary\" and .connections==1 and .dtls_version==$$ver and .cipher_suite==$$suite and .cipher==\"$$cname\" and .client_records==3 and .server_records==3 and .cid_records==6 and .status==\"ok\")" "$$dir/$$name.jsonl"; \
	  (ulimit -s 3072; timeout 10 $(DECODED) "$$dir/$$name.dsb.pcapng" --decode dtls 4433 --decrypt --dsb --raw-a) >"$$dir/$$name.a"; \
	  (ulimit -s 3072; timeout 10 $(DECODED) "$$dir/$$name.pcap" --decode dtls 4433 --decrypt --keylog "$$dir/$$name.keys" --raw-a) | cmp - "$$dir/$$name.a"; \
	  (ulimit -s 3072; timeout 10 $(DECODED) "$$dir/$$name.dsb.pcapng" --decode dtls 4433 --decrypt --dsb --raw-b) >"$$dir/$$name.b"; \
	  (ulimit -s 3072; timeout 10 $(DECODED) "$$dir/$$name.pcap" --decode dtls 4433 --decrypt --keylog "$$dir/$$name.keys" --raw-b) | cmp - "$$dir/$$name.b"; \
	  grep -Fq "DTLS13-CID-PRE-MIGRATION" "$$dir/$$name.a"; \
	  grep -Fq "DTLS13-CID-POST-NAT-MIGRATION" "$$dir/$$name.a"; \
	  grep -Fq "DTLS13-CID-EPOCH4-KEYUPDATE" "$$dir/$$name.a"; \
	  grep -Fq "SRV-DTLS13-CID-PRE-MIGRATION" "$$dir/$$name.b"; \
	  grep -Fq "SRV-DTLS13-CID-POST-NAT-MIGRATION" "$$dir/$$name.b"; \
	  tshark_dtls13_ch_cid=$$(timeout 15 $(TSHARK) -n -r "$$dir/$$name.dsb.pcapng" -Y 'dtls.handshake.type==1 and dtls.handshake.extension.type==54' -T fields -e frame.number); \
	  test "$$tshark_dtls13_ch_cid" = "1"; \
	  tshark_dtls13_sh_cid=$$(timeout 15 $(TSHARK) -n -r "$$dir/$$name.dsb.pcapng" -Y "dtls.handshake.type==2 and dtls.handshake.ciphersuite==$$suite_hex and dtls.handshake.extension.type==43" -T fields -e frame.number); \
	  test "$$tshark_dtls13_sh_cid" = "2"; \
	done; \
	reject() { local want="$$1"; shift; local status=0; "$$@" >"$$dir/out" 2>"$$dir/err" || status=$$?; test "$$status" = "$$want"; test ! -s "$$dir/out"; }; \
	reject 15 timeout 10 $(INSPECT) "$$dir/nginx_h1_tls13.pcap" --follow 1 --tls --keylog "$$dir/nginx_h1_tls13.keys"; \
	reject 15 timeout 10 $(INSPECT) "$$dir/nginx_h1_tls13.dsb.pcapng" --follow 1 --tls --dsb; \
	reject 15 timeout 10 $(INSPECT) "$$dir/nginx_h1_tls13_obj.dsb.pcapng" --follow 1 --tls --dsb --objects; \
	reject 15 timeout 10 $(INSPECT) "$$dir/nginx_h1_tls13_obj.dsb.pcapng" --follow 1 --tls --dsb --decoded 2; \
	reject 15 timeout 10 $(INSPECT) "$$dir/dtls12_aes128.dsb.pcapng" --decode dtls 4433 --decrypt --dsb; \
	reject 15 timeout 10 $(INSPECT) "$$dir/dtls13_aes128.dsb.pcapng" --decode dtls 4433 --decrypt --dsb; \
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
	reject 19 timeout 10 $(DECODED) "$$dir/tampered_tls13_resume.pcap" --follow "$$conn2_first" --tls --keylog "$$dir/tls13_multi_resume.keys" --raw-a; \
	reject 19 timeout 10 $(DECODED) "$$dir/tampered_dtls12.pcap" --decode dtls 4433 --decrypt --keylog "$$dir/dtls12_aes128.keys" --raw-b; \
	reject 19 timeout 10 $(DECODED) "$$dir/tampered_dtls13.pcap" --decode dtls 4433 --decrypt --keylog "$$dir/dtls13_aes128.keys" --raw-a; \
	reject 19 timeout 10 $(DECODED) "$$dir/tampered_dtls12_cid_hdr.pcap" --decode dtls 4433 --decrypt --keylog "$$dir/dtls12_cid_aes128.keys" --raw-a; \
	reject 19 timeout 10 $(DECODED) "$$dir/tampered_dtls12_cid_ct.pcap" --decode dtls 4433 --decrypt --keylog "$$dir/dtls12_cid_aes128.keys" --raw-b; \
	reject 19 timeout 10 $(DECODED) "$$dir/tampered_dtls13_cid_hdr.pcap" --decode dtls 4433 --decrypt --keylog "$$dir/dtls13_cid_aes128.keys" --raw-b; \
	reject 19 timeout 10 $(DECODED) "$$dir/tampered_dtls13_cid_ct.pcap" --decode dtls 4433 --decrypt --keylog "$$dir/dtls13_cid_aes128.keys" --raw-b; \
	reject 19 timeout 10 $(DECODED) "$$dir/dtls12_aes128.pcap" --decode dtls 4433 --decrypt --dsb --raw-a; \
	reject 19 timeout 10 $(DECODED) "$$dir/dtls13_aes128.pcap" --decode dtls 4433 --decrypt --dsb --raw-a; \
	reject 8 timeout 10 $(DECODED) "$$dir/dtls12_aes128.dsb.pcapng" --decode dtls 9999 --decrypt --dsb; \
	reject 3 timeout 10 $(DECODED) "$$dir/nginx_h1_tls13.pcap" --follow 1 --tls --keylog "$$dir/missing.keys"; \
	reject 3 timeout 10 $(DECODED) "$$dir/dtls12_aes128.pcap" --decode dtls 4433 --decrypt --keylog "$$dir/missing.keys"; \
	reject 2 timeout 10 $(DECODED) "$$dir/nginx_h1_tls13.pcap" --follow 1 --tls --keylog; \
	reject 2 timeout 10 $(DECODED) "$$dir/nginx_h1_tls13.pcap" --follow 1 --tls --dsb --unknown; \
	reject 2 timeout 10 $(DECODED) "$$dir/nginx_h1_tls13.pcap" --follow 1 --tls --dsb --http extra; \
	reject 2 timeout 10 $(DECODED) "$$dir/nginx_h1_tls13_obj.dsb.pcapng" --follow 1 --tls --dsb --object 0; \
	reject 2 timeout 10 $(DECODED) "$$dir/nginx_h1_tls13_obj.dsb.pcapng" --follow 1 --tls --dsb --decoded 0; \
	reject 2 timeout 10 $(DECODED) "$$dir/nginx_h1_tls13_obj.dsb.pcapng" --follow 1 --tls --dsb --mqtt --objects; \
	reject 2 timeout 10 $(DECODED) "$$dir/nginx_h1_tls13_obj.dsb.pcapng" --follow 1 --tls --dsb --objects extra; \
	reject 2 timeout 10 $(DECODED) "$$dir/dtls12_aes128.dsb.pcapng" --decode dtls 4433 --decrypt --dsb --unknown; \
	reject 2 timeout 10 $(DECODED) "$$dir/dtls12_aes128.dsb.pcapng" --decode dtls 4433 --decrypt --dsb --raw-a extra
