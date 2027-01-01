# Differential decrypted application-layer checks against TShark across
# live loopback TLS 1.3 and live aioquic QUIC v1 / HTTP/3 sessions:
#   - DoT (RFC 7858 DNS over TLS)
#   - MQTT-TLS (MQTT 3.1.1 & MQTT 5.0 over TLS 1.3, records + message/topic export)
#   - WSS (RFC 6455 WebSocket over TLS 1.3, message catalog + raw payload export)
#   - gRPC / Protobuf over TLS 1.3 HTTP/2 (ALPN h2)
#   - DoH (RFC 8484 DNS over HTTPS) over TLS 1.3 HTTP/1.1 & HTTP/2 (POST + GET)
#   - DoQ (RFC 9250 DNS over QUIC) via live aioquic (ALPN doq)
#   - DoH over HTTP/3 via live aioquic (ALPN h3, POST + GET)
#   - Adversarial tampered ciphertext, corrupt framing, pure-build & CLI refusals
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
OMEGA ?= omega
INSPECT ?= build/inspect/inspect
DECODED ?= build/decoded/inspect_decoded
TSHARK ?= tshark
EDITCAP ?= editcap
AIOQUIC_PY := $(shell if python3 -c 'import aioquic' 2>/dev/null; then echo python3; else echo /usr/bin/python3; fi)
D := build/differential/tls-apps-decrypt
.PHONY: check
check:
	mkdir -p $(D)
	test -x $(DECODED) || timeout 180 $(OMEGA) build --build-dir build/decoded tools/inspect/decoded.omg </dev/null
	test -x $(INSPECT) || timeout 180 $(OMEGA) build --build-dir build/inspect tools/inspect/build.omg </dev/null
	dir=$$(mktemp -d $(D)/run.XXXXXXXX); \
	trap 'rm -rf "$$dir"' EXIT; \
	timeout 45 $(AIOQUIC_PY) tests/differential/tls_apps_decrypt_gen.py "$$dir"; \
	for name in dot mqtt3_tls mqtt5_tls wss grpc_tls doh_h1 doh_h2 doq_live doh_h3_live; do \
	  $(EDITCAP) --inject-secrets tls,"$$dir/$$name.keys" "$$dir/$$name.pcap" "$$dir/$$name.dsb.pcapng"; \
	done; \
	(ulimit -s 3072; timeout 10 $(DECODED) "$$dir/dot.pcap" --follow 1 --tls --keylog "$$dir/dot.keys" --dns) >"$$dir/dot.kl.jsonl"; \
	(ulimit -s 3072; timeout 10 $(DECODED) "$$dir/dot.dsb.pcapng" --follow 1 --tls --dsb --dns) >"$$dir/dot.dsb.jsonl"; \
	cmp "$$dir/dot.kl.jsonl" "$$dir/dot.dsb.jsonl"; \
	jq -es 'length==3 and .[0].kind=="dot_decrypted" and .[0].from=="a" and .[0].dns_id==16706 and .[0].response==false and .[0].qname=="dot.cathedral.test" and .[0].qtype==1 and .[1].kind=="dot_decrypted" and .[1].from=="b" and .[1].dns_id==16706 and .[1].response==true and .[1].answers==1 and .[2].kind=="dot_decrypted_summary" and .[2].queries==1 and .[2].responses==1 and .[2].status=="ok"' "$$dir/dot.dsb.jsonl"; \
	tshark_dot=$$(timeout 15 $(TSHARK) -n -r "$$dir/dot.dsb.pcapng" -Y 'dns.qry.name == "dot.cathedral.test"' -T fields -e dns.id -e dns.count.answers | paste -sd';' -); \
	test "$$tshark_dot" = $$'0x4142\t0;0x4142\t1'; \
	(ulimit -s 3072; timeout 10 $(DECODED) "$$dir/mqtt3_tls.dsb.pcapng" --follow 1 --tls --dsb --mqtt) >"$$dir/m3.rec.jsonl"; \
	jq -es 'any(.[]; .kind=="mqtt" and .from=="a" and .type==3 and .id==7 and .qos==1) and any(.[]; .kind=="mqtt" and .from=="b" and .type==4 and .id==7)' "$$dir/m3.rec.jsonl"; \
	(ulimit -s 3072; timeout 10 $(DECODED) "$$dir/mqtt3_tls.dsb.pcapng" --follow 1 --tls --dsb --mqtt --messages) >"$$dir/m3.msgs.jsonl"; \
	jq -es 'length==1 and .[0].kind=="mqtt_message" and .[0].number==1 and .[0].qos==1 and .[0].length==5' "$$dir/m3.msgs.jsonl"; \
	test "$$(timeout 10 $(DECODED) "$$dir/mqtt3_tls.dsb.pcapng" --follow 1 --tls --dsb --mqtt --topic 1)" = "sensors/temp"; \
	test "$$(timeout 10 $(DECODED) "$$dir/mqtt3_tls.dsb.pcapng" --follow 1 --tls --dsb --mqtt --message 1)" = "22.5C"; \
	test "$$(timeout 15 $(TSHARK) -n -r "$$dir/mqtt3_tls.dsb.pcapng" -Y 'mqtt.msgtype == 3' -T fields -e mqtt.topic -e mqtt.msg)" = $$'sensors/temp\t32322e3543'; \
	(ulimit -s 3072; timeout 10 $(DECODED) "$$dir/mqtt5_tls.dsb.pcapng" --follow 1 --tls --dsb --mqtt5) >"$$dir/m5.rec.jsonl"; \
	jq -es 'any(.[]; .kind=="mqtt5" and .from=="a" and .type==3 and .message_length==9) and any(.[]; .kind=="mqtt5" and .from=="b" and .type==2)' "$$dir/m5.rec.jsonl"; \
	(ulimit -s 3072; timeout 10 $(DECODED) "$$dir/mqtt5_tls.dsb.pcapng" --follow 1 --tls --dsb --mqtt5 --messages) >"$$dir/m5.msgs.jsonl"; \
	jq -es 'length==1 and .[0].kind=="mqtt5_message" and .[0].number==1 and .[0].length==9' "$$dir/m5.msgs.jsonl"; \
	test "$$(timeout 10 $(DECODED) "$$dir/mqtt5_tls.dsb.pcapng" --follow 1 --tls --dsb --mqtt5 --topic 1)" = "telemetry/v5"; \
	test "$$(timeout 10 $(DECODED) "$$dir/mqtt5_tls.dsb.pcapng" --follow 1 --tls --dsb --mqtt5 --message 1)" = "ok-v5-tls"; \
	test "$$(timeout 15 $(TSHARK) -n -r "$$dir/mqtt5_tls.dsb.pcapng" -Y 'mqtt.msgtype == 3' -T fields -e mqtt.topic)" = "telemetry/v5"; \
	(ulimit -s 3072; timeout 10 $(DECODED) "$$dir/wss.pcap" --follow 1 --tls --keylog "$$dir/wss.keys" --websocket) >"$$dir/wss.kl.jsonl"; \
	(ulimit -s 3072; timeout 10 $(DECODED) "$$dir/wss.dsb.pcapng" --follow 1 --tls --dsb --websocket --messages) >"$$dir/wss.dsb.jsonl"; \
	cmp "$$dir/wss.kl.jsonl" "$$dir/wss.dsb.jsonl"; \
	jq -es 'length==2 and .[0].kind=="websocket_message" and .[0].from=="a" and .[0].opcode==1 and .[0].length==14 and .[1].kind=="websocket_message" and .[1].from=="b" and .[1].opcode==2 and .[1].length==5' "$$dir/wss.dsb.jsonl"; \
	test "$$(timeout 10 $(DECODED) "$$dir/wss.dsb.pcapng" --follow 1 --tls --dsb --websocket --message 1)" = "hello-over-wss"; \
	test "$$(timeout 10 $(DECODED) "$$dir/wss.dsb.pcapng" --follow 1 --tls --dsb --websocket --message 2 | od -An -tx1 | tr -d ' \n')" = "deadbeef42"; \
	test "$$(timeout 15 $(TSHARK) -n -r "$$dir/wss.dsb.pcapng" -Y 'websocket.opcode == 1' -T fields -e websocket.payload.text)" = "hello-over-wss"; \
	(ulimit -s 3072; timeout 10 $(DECODED) "$$dir/grpc_tls.pcap" --follow 1 --tls --keylog "$$dir/grpc_tls.keys" --grpc) >"$$dir/grpc.kl.jsonl"; \
	(ulimit -s 3072; timeout 10 $(DECODED) "$$dir/grpc_tls.dsb.pcapng" --follow 1 --tls --dsb --grpc) >"$$dir/grpc.dsb.jsonl"; \
	cmp "$$dir/grpc.kl.jsonl" "$$dir/grpc.dsb.jsonl"; \
	jq -es 'length==3 and .[0].kind=="grpc_decrypted" and .[0].from=="a" and .[0].stream==1 and .[0].path=="/cathedral.echo.Echo/Ping" and .[0].compressed==false and .[0].protobuf_fields==2 and .[0].fields[0].number==1 and .[0].fields[0].wire_type==2 and .[0].fields[0].length==8 and .[0].fields[1].number==2 and .[0].fields[1].varint==42 and .[1].kind=="grpc_decrypted" and .[1].from=="b" and .[1].http_status=="200" and .[1].grpc_status=="0" and .[1].fields[1].varint==99 and .[2].kind=="grpc_decrypted_summary" and .[2].requests==1 and .[2].responses==1 and .[2].status=="ok"' "$$dir/grpc.dsb.jsonl"; \
	test "$$(timeout 15 $(TSHARK) -n -r "$$dir/grpc_tls.dsb.pcapng" -Y 'http2.headers.path' -T fields -e http2.headers.path)" = "/cathedral.echo.Echo/Ping"; \
	test "$$(timeout 15 $(TSHARK) -n -r "$$dir/grpc_tls.dsb.pcapng" -Y 'http2.header.name == "grpc-status" && http2.header.value == "0"' -T fields -e grpc.message_length)" = "12"; \
	(ulimit -s 3072; timeout 10 $(DECODED) "$$dir/doh_h1.pcap" --follow 1 --tls --keylog "$$dir/doh_h1.keys" --http --doh) >"$$dir/doh1.kl.jsonl"; \
	(ulimit -s 3072; timeout 10 $(DECODED) "$$dir/doh_h1.dsb.pcapng" --follow 1 --tls --dsb --doh) >"$$dir/doh1.dsb.jsonl"; \
	cmp "$$dir/doh1.kl.jsonl" "$$dir/doh1.dsb.jsonl"; \
	jq -es 'length==5 and .[0].kind=="doh_decrypted" and .[0].http_version=="1.1" and .[0].from=="a" and .[0].dns_id==4369 and .[0].qname=="doh-post.cathedral.test" and .[0].qtype==1 and .[1].from=="b" and .[1].answers==1 and .[2].from=="a" and .[2].dns_id==8738 and .[2].qname=="doh-get.cathedral.test" and .[2].qtype==28 and .[3].from=="b" and .[3].answers==1 and .[4].kind=="doh_decrypted_summary" and .[4].queries==2 and .[4].responses==2' "$$dir/doh1.dsb.jsonl"; \
	tshark_doh1=$$(timeout 15 $(TSHARK) -n -r "$$dir/doh_h1.dsb.pcapng" -Y 'dns.qry.name' -T fields -e dns.qry.name | tr ',' '\n' | LC_ALL=C sort -u | paste -sd, -); \
	test "$$tshark_doh1" = "doh-get.cathedral.test,doh-post.cathedral.test"; \
	(ulimit -s 3072; timeout 10 $(DECODED) "$$dir/doh_h2.pcap" --follow 1 --tls --keylog "$$dir/doh_h2.keys" --http2 --doh) >"$$dir/doh2.kl.jsonl"; \
	(ulimit -s 3072; timeout 10 $(DECODED) "$$dir/doh_h2.dsb.pcapng" --follow 1 --tls --dsb --doh) >"$$dir/doh2.dsb.jsonl"; \
	cmp "$$dir/doh2.kl.jsonl" "$$dir/doh2.dsb.jsonl"; \
	jq -es 'length==5 and .[0].kind=="doh_decrypted" and .[0].http_version=="2" and .[0].stream==1 and .[0].dns_id==13107 and .[0].qname=="doh-h2.cathedral.test" and .[1].from=="b" and .[1].answers==1 and .[2].stream==3 and .[2].dns_id==17476 and .[2].qname=="doh-h2-get.cathedral.test" and .[3].from=="b" and .[3].answers==1 and .[4].kind=="doh_decrypted_summary" and .[4].queries==2 and .[4].responses==2' "$$dir/doh2.dsb.jsonl"; \
	tshark_doh2=$$(timeout 15 $(TSHARK) -n -r "$$dir/doh_h2.dsb.pcapng" -Y 'dns.qry.name' -T fields -e dns.qry.name | tr ',' '\n' | LC_ALL=C sort -u | paste -sd, -); \
	test "$$tshark_doh2" = "doh-h2-get.cathedral.test,doh-h2.cathedral.test"; \
	(ulimit -s 3072; timeout 10 $(DECODED) "$$dir/doq_live.pcap" --decode quic 853 --decrypt --keylog "$$dir/doq_live.keys" --doq) >"$$dir/doq.kl.jsonl"; \
	(ulimit -s 3072; timeout 10 $(DECODED) "$$dir/doq_live.dsb.pcapng" --decode quic 853 --decrypt --dsb --doq) >"$$dir/doq.dsb.jsonl"; \
	cmp "$$dir/doq.kl.jsonl" "$$dir/doq.dsb.jsonl"; \
	jq -es 'length==5 and any(.[]; .kind=="doq_decrypted" and .direction=="client" and .stream_id==0 and .qname=="doq-a.cathedral.test" and .qtype==1) and any(.[]; .kind=="doq_decrypted" and .direction=="server" and .stream_id==0 and .answers==1) and any(.[]; .kind=="doq_decrypted" and .direction=="client" and .stream_id==4 and .qname=="doq-aaaa.cathedral.test" and .qtype==28) and any(.[]; .kind=="doq_decrypted" and .direction=="server" and .stream_id==4 and .answers==1) and last.kind=="doq_decrypted_summary" and last.queries==2 and last.responses==2' "$$dir/doq.dsb.jsonl"; \
	tshark_doq=$$(timeout 15 $(TSHARK) -n -r "$$dir/doq_live.dsb.pcapng" -d udp.port==853,quic -Y 'dns.qry.name' -T fields -e dns.qry.name | tr ',' '\n' | LC_ALL=C sort -u | paste -sd, -); \
	test "$$tshark_doq" = "doq-a.cathedral.test,doq-aaaa.cathedral.test"; \
	(ulimit -s 3072; timeout 10 $(DECODED) "$$dir/doh_h3_live.pcap" --decode http3 443 --decrypt --keylog "$$dir/doh_h3_live.keys" --doh) >"$$dir/doh3.kl.jsonl"; \
	(ulimit -s 3072; timeout 10 $(DECODED) "$$dir/doh_h3_live.dsb.pcapng" --decode http3 443 --decrypt --dsb --doh) >"$$dir/doh3.dsb.jsonl"; \
	cmp "$$dir/doh3.kl.jsonl" "$$dir/doh3.dsb.jsonl"; \
	(ulimit -s 3072; timeout 10 $(DECODED) "$$dir/doh_h3_live.dsb.pcapng" --decode quic 443 --decrypt --dsb --http3 --doh) | cmp - "$$dir/doh3.dsb.jsonl"; \
	jq -es 'length==5 and any(.[]; .kind=="doh_decrypted" and .http_version=="3" and .direction=="client" and .dns_id==21845 and .qname=="doh-h3-post.cathedral.test") and any(.[]; .kind=="doh_decrypted" and .http_version=="3" and .direction=="server" and .dns_id==21845 and .answers==1) and any(.[]; .kind=="doh_decrypted" and .http_version=="3" and .direction=="client" and .dns_id==26214 and .qname=="doh-h3-get.cathedral.test") and any(.[]; .kind=="doh_decrypted" and .http_version=="3" and .direction=="server" and .dns_id==26214 and .answers==1) and last.kind=="doh_decrypted_summary" and last.http_version=="3" and last.queries==2 and last.responses==2' "$$dir/doh3.dsb.jsonl"; \
	tshark_doh3=$$(timeout 15 $(TSHARK) -n -r "$$dir/doh_h3_live.dsb.pcapng" -Y 'http3.data' -T fields -e http3.data | wc -l); \
	test "$$tshark_doh3" -ge 3; \
	reject() { local want="$$1"; shift; local status=0; "$$@" >"$$dir/out" 2>"$$dir/err" || status=$$?; test "$$status" = "$$want"; test ! -s "$$dir/out"; }; \
	reject_corrupt() { local want="$$1"; shift; local status=0; "$$@" >"$$dir/out" 2>"$$dir/err" || status=$$?; test "$$status" = "$$want"; test -s "$$dir/err"; ! grep -q '_summary' "$$dir/out"; }; \
	reject 15 timeout 10 $(INSPECT) "$$dir/grpc_tls.dsb.pcapng" --follow 1 --tls --dsb --grpc; \
	reject 15 timeout 10 $(INSPECT) "$$dir/doh_h1.dsb.pcapng" --follow 1 --tls --dsb --doh; \
	reject 15 timeout 10 $(INSPECT) "$$dir/wss.dsb.pcapng" --follow 1 --tls --dsb --websocket; \
	reject 15 timeout 10 $(INSPECT) "$$dir/doq_live.dsb.pcapng" --decode quic 853 --decrypt --dsb --doq; \
	reject 15 timeout 10 $(INSPECT) "$$dir/doh_h3_live.dsb.pcapng" --decode http3 443 --decrypt --dsb --doh; \
	reject 19 timeout 10 $(DECODED) "$$dir/tampered_grpc_tls.pcap" --follow 1 --tls --keylog "$$dir/grpc_tls.keys" --grpc; \
	reject_corrupt 20 timeout 10 $(DECODED) "$$dir/corrupt_grpc_tls.pcap" --follow 1 --tls --keylog "$$dir/corrupt_grpc_tls.keys" --grpc; \
	reject_corrupt 20 timeout 10 $(DECODED) "$$dir/corrupt_doh_h1.pcap" --follow 1 --tls --keylog "$$dir/corrupt_doh_h1.keys" --doh; \
	reject_corrupt 20 timeout 10 $(DECODED) "$$dir/corrupt_doq_live.pcap" --decode quic 853 --decrypt --keylog "$$dir/corrupt_doq_live.keys" --doq; \
	reject 21 timeout 10 $(DECODED) "$$dir/wss.dsb.pcapng" --follow 1 --tls --dsb --websocket --message 99; \
	reject 2 timeout 10 $(DECODED) "$$dir/doq_live.dsb.pcapng" --decode quic 853 --decrypt --dsb --http3 --doq; \
	reject 2 timeout 10 $(DECODED) "$$dir/doq_live.dsb.pcapng" --decode quic 853 --decrypt --dsb --doh; \
	reject 2 timeout 10 $(DECODED) "$$dir/wss.dsb.pcapng" --follow 1 --tls --dsb --websocket --topic 1; \
	reject 2 timeout 10 $(DECODED) "$$dir/grpc_tls.dsb.pcapng" --follow 1 --tls --dsb --grpc extra; \
	echo "ALL DECRYPTED APP PROTOCOL CHECKS (DoT, MQTT-TLS 3.1.1/5, WSS, gRPC/Protobuf, DoH H1/H2/H3, DoQ) PASSED"
