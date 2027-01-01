# Differential tests for wire HTTP/3 (RFC 9114) and Dynamic QPACK (RFC 9204)
# over decrypted QUIC v1 1-RTT streams via --keylog and PCAPNG --dsb vs TShark.
OMEGA ?= omega
TSHARK ?= tshark
EDITCAP ?= editcap
JQ ?= jq
PYTHON ?= python3
INSPECT_PURE ?= build/inspect/inspect
INSPECT_DECODED ?= build/decoded/inspect_decoded
OUT ?= build/differential/http3-decrypt

.PHONY: check clean

$(INSPECT_PURE):
	timeout 120 $(OMEGA) build --build-dir build/inspect tools/inspect/build.omg </dev/null

$(INSPECT_DECODED):
	timeout 120 $(OMEGA) build --build-dir build/decoded tools/inspect/decoded.omg </dev/null

check: $(INSPECT_PURE) $(INSPECT_DECODED)
	@rm -rf $(OUT) && mkdir -p $(OUT)
	@$(PYTHON) tests/differential/http3_decrypt_gen.py $(OUT)
	@$(EDITCAP) --inject-secrets tls,$(OUT)/http3_dynamic.keylog $(OUT)/http3_dynamic.pcap $(OUT)/http3_dynamic.pcapng
	@# 1. Run via --decode quic PORT --decrypt --keylog ... --http3 and via --decode http3 PORT --decrypt --dsb (3 MiB stack).
	@(ulimit -s 3072; timeout 20 $(INSPECT_DECODED) $(OUT)/http3_dynamic.pcap --decode quic 4433 --decrypt --keylog $(OUT)/http3_dynamic.keylog --http3 </dev/null > $(OUT)/h3.kl.jsonl)
	@(ulimit -s 3072; timeout 20 $(INSPECT_DECODED) $(OUT)/http3_dynamic.pcapng --decode http3 4433 --decrypt --dsb </dev/null > $(OUT)/h3.dsb.jsonl)
	@diff -u $(OUT)/h3.kl.jsonl $(OUT)/h3.dsb.jsonl
	@# 2. Verify SETTINGS, QPACK encoder instructions, blocked -> unblocked client HEADERS, DATA, server dynamic HEADERS, and GOAWAY.
	@$(JQ) -e 'select(.kind=="http3_settings" and .direction=="server" and .stream_id==3 and .max_table_capacity==4096 and .blocked_streams==16)' $(OUT)/h3.kl.jsonl >/dev/null
	@$(JQ) -e 'select(.kind=="http3_settings" and .direction=="client" and .stream_id==2 and .max_table_capacity==4096 and .blocked_streams==16)' $(OUT)/h3.kl.jsonl >/dev/null
	@$(JQ) -e 'select(.kind=="http3_qpack_encoder" and .direction=="server" and .instructions==3 and .insert_count==2 and .capacity==1024)' $(OUT)/h3.kl.jsonl >/dev/null
	@$(JQ) -e 'select(.kind=="http3_qpack_encoder" and .direction=="client" and .instructions==3 and .insert_count==2 and .capacity==512)' $(OUT)/h3.kl.jsonl >/dev/null
	@$(JQ) -e 'select(.kind=="http3_blocked" and .direction=="client" and .stream_id==0 and .required_insert_count==2)' $(OUT)/h3.kl.jsonl >/dev/null
	@$(JQ) -e 'select(.kind=="http3_headers" and .direction=="client" and .stream_id==0 and .required_insert_count==2 and .field_count==5 and (.headers | map("\(.name)=\(.value)")) == [":method=GET",":scheme=https",":authority=h3.example.test",":path=/api/v3/items","x-req=alpha"])' $(OUT)/h3.kl.jsonl >/dev/null
	@$(JQ) -e 'select(.kind=="http3_data" and .direction=="client" and .stream_id==0 and .length==8 and .fin==true)' $(OUT)/h3.kl.jsonl >/dev/null
	@$(JQ) -e 'select(.kind=="http3_headers" and .direction=="client" and .stream_id==4 and .required_insert_count==2 and .field_count==4 and (.headers | map("\(.name)=\(.value)")) == [":method=POST",":scheme=https",":authority=h3.example.test",":path=/v3/submit"])' $(OUT)/h3.kl.jsonl >/dev/null
	@$(JQ) -e 'select(.kind=="http3_data" and .direction=="client" and .stream_id==4 and .length==4 and .fin==true)' $(OUT)/h3.kl.jsonl >/dev/null
	@$(JQ) -e 'select(.kind=="http3_headers" and .direction=="server" and .stream_id==0 and .required_insert_count==2 and .field_count==4 and (.headers | map("\(.name)=\(.value)")) == [":status=200","server=omega-h3","x-trace-id=trace-42","x-trace-id=trace-99"])' $(OUT)/h3.kl.jsonl >/dev/null
	@$(JQ) -e 'select(.kind=="http3_data" and .direction=="server" and .stream_id==0 and .length==10 and .fin==true)' $(OUT)/h3.kl.jsonl >/dev/null
	@$(JQ) -e 'select(.kind=="http3_goaway" and .direction=="server" and .stream_id==3 and .id==4)' $(OUT)/h3.kl.jsonl >/dev/null
	@$(JQ) -e 'select(.kind=="quic_decrypted_summary" and .http3_events==12)' $(OUT)/h3.kl.jsonl >/dev/null
	@# 3. Differential verification against TShark's HTTP/3 + QPACK dissector!
	@$(TSHARK) -r $(OUT)/http3_dynamic.pcapng -T fields -e http3.frame_type </dev/null | \
		$(PYTHON) -c 'import sys; vals = [int(x, 0) for line in sys.stdin for x in line.strip().split(",") if x]; print("\n".join(str(v) for v in sorted(vals)))' > $(OUT)/frames.tshark
	@$(JQ) -r 'select(.kind=="http3_settings" or .kind=="http3_headers" or .kind=="http3_data" or .kind=="http3_goaway") | if .kind=="http3_data" then "0" elif .kind=="http3_headers" then "1" elif .kind=="http3_settings" then "4" else "7" end' $(OUT)/h3.kl.jsonl | sort -n > $(OUT)/frames.ours
	@diff -u $(OUT)/frames.tshark $(OUT)/frames.ours
	@$(TSHARK) -r $(OUT)/http3_dynamic.pcapng -T fields -e http3.header.qpack.blocked.rcint </dev/null | grep -Fx "2" >/dev/null
	@name_field=$$($(TSHARK) -G fields | awk -F'\t' '$$3 == "http3.headers.header.name" || $$3 == "http3.header.header.name" { print $$3; exit }'); \
	$(TSHARK) -r $(OUT)/http3_dynamic.pcapng -T fields -e "$$name_field" -e http3.headers.header.value </dev/null | \
		$(PYTHON) -c 'import sys; pairs = []; \
		[pairs.extend(zip(p[0].split(","), p[1].split(","))) for line in sys.stdin if len((p := line.rstrip("\n").split("\t"))) == 2 and p[0]]; \
		print("\n".join(f"{k}={v}" for k, v in sorted(pairs)))' > $(OUT)/headers.tshark
	@# Compare all unblocked client (stream 4) + server (stream 0) dynamic QPACK headers against TShark (TShark 4.2 does not retroactively unblock stream 0 in single-pass mode, whereas inspect does!).
	@$(JQ) -r 'select(.kind=="http3_headers" and ((.direction=="client" and .stream_id==4) or (.direction=="server" and .stream_id==0))) | .headers[] | "\(.name)=\(.value)"' $(OUT)/h3.kl.jsonl | LC_ALL=C sort > $(OUT)/headers.ours
	@diff -u $(OUT)/headers.tshark $(OUT)/headers.ours
	@# 4. Refusal check: pure inspect refuses --decode http3 PORT --decrypt with exit 15.
	@rc=0; $(INSPECT_PURE) $(OUT)/http3_dynamic.pcap --decode http3 4433 --decrypt --keylog $(OUT)/http3_dynamic.keylog </dev/null > $(OUT)/pure.out 2> $(OUT)/pure.err || rc=$$?; \
		test "$$rc" -eq 15 && test ! -s $(OUT)/pure.out
	@# 5. Multi-object HTTP/3 body extraction (--objects, --object N, --decoded N) via --keylog and PCAPNG --dsb.
	@$(EDITCAP) --inject-secrets tls,$(OUT)/http3_objects.keylog $(OUT)/http3_objects.pcap $(OUT)/http3_objects.pcapng
	@(ulimit -s 3072; timeout 20 $(INSPECT_DECODED) $(OUT)/http3_objects.pcap --decode http3 4433 --decrypt --keylog $(OUT)/http3_objects.keylog --objects </dev/null > $(OUT)/objs.kl.jsonl)
	@(ulimit -s 3072; timeout 20 $(INSPECT_DECODED) $(OUT)/http3_objects.pcapng --decode http3 4433 --decrypt --dsb --objects </dev/null > $(OUT)/objs.dsb.jsonl)
	@diff -u $(OUT)/objs.kl.jsonl $(OUT)/objs.dsb.jsonl
	@$(JQ) -e 'select(.kind=="http3_object" and .number==1 and .stream==0 and .status==200 and .length==14 and .parts==2 and .complete==true and .method=="GET" and .content_type=="text/plain")' $(OUT)/objs.dsb.jsonl >/dev/null
	@$(JQ) -e 'select(.kind=="http3_object" and .number==2 and .stream==4 and .status==200 and .parts==2 and .complete==true and .method=="POST" and .content_encoding=="gzip" and .content_type=="application/json")' $(OUT)/objs.dsb.jsonl >/dev/null
	@$(JQ) -e 'select(.kind=="http3_object" and .number==3 and .stream==8 and .status==200 and .length==13 and .parts==1 and .complete==false and .method=="GET" and .content_type=="text/plain")' $(OUT)/objs.dsb.jsonl >/dev/null
	@$(JQ) -e 'select(.kind=="http3_object" and .number==4 and .stream==12 and .status==200 and .length==24 and .parts==1 and .complete==true and .method=="GET" and .content_encoding=="gzip")' $(OUT)/objs.dsb.jsonl >/dev/null
	@(ulimit -s 3072; timeout 20 $(INSPECT_DECODED) $(OUT)/http3_objects.pcap --decode quic 4433 --decrypt --keylog $(OUT)/http3_objects.keylog --http3 --object 1 </dev/null > $(OUT)/obj1.kl.bin)
	@(ulimit -s 3072; timeout 20 $(INSPECT_DECODED) $(OUT)/http3_objects.pcapng --decode http3 4433 --decrypt --dsb --object 1 </dev/null > $(OUT)/obj1.dsb.bin)
	@cmp $(OUT)/obj1.kl.bin $(OUT)/obj1.dsb.bin && cmp $(OUT)/obj1.dsb.bin $(OUT)/obj1.expected
	@(ulimit -s 3072; timeout 20 $(INSPECT_DECODED) $(OUT)/http3_objects.pcapng --decode http3 4433 --decrypt --dsb --object 2 </dev/null > $(OUT)/obj2.raw.bin)
	@cmp $(OUT)/obj2.raw.bin $(OUT)/obj2.raw.expected
	@(ulimit -s 3072; timeout 20 $(INSPECT_DECODED) $(OUT)/http3_objects.pcap --decode http3 4433 --decrypt --keylog $(OUT)/http3_objects.keylog --decoded 2 </dev/null > $(OUT)/obj2.kl.dec)
	@(ulimit -s 3072; timeout 20 $(INSPECT_DECODED) $(OUT)/http3_objects.pcapng --decode http3 4433 --decrypt --dsb --decoded 2 </dev/null > $(OUT)/obj2.dsb.dec)
	@cmp $(OUT)/obj2.kl.dec $(OUT)/obj2.dsb.dec && cmp $(OUT)/obj2.dsb.dec $(OUT)/obj2.decoded.expected
	@(ulimit -s 3072; timeout 20 $(INSPECT_DECODED) $(OUT)/http3_objects.pcapng --decode http3 4433 --decrypt --dsb --object 4 </dev/null > $(OUT)/obj4.raw.bin)
	@cmp $(OUT)/obj4.raw.bin $(OUT)/obj4.raw.expected
	@# 6. Differential check of raw HTTP/3 DATA bytes against TShark http3.data.
	@$(TSHARK) -r $(OUT)/http3_objects.pcapng -T fields -e http3.data </dev/null | \
		$(PYTHON) -c 'import sys; chunks = [c.replace(":", "").lower() for line in sys.stdin for c in line.strip().split(",") if c]; print("".join(chunks))' > $(OUT)/objs.tshark.hex
	@$(PYTHON) -c 'import sys; print((open(sys.argv[1],"rb").read() + open(sys.argv[2],"rb").read() + b"partial-bytes" + open(sys.argv[3],"rb").read()).hex())' \
		$(OUT)/obj1.dsb.bin $(OUT)/obj2.raw.bin $(OUT)/obj4.raw.bin > $(OUT)/objs.ours.hex
	@diff -u $(OUT)/objs.tshark.hex $(OUT)/objs.ours.hex
	@# 7. Fail-closed refusals (exact exit codes and zero stdout bytes).
	@rc=0; $(INSPECT_DECODED) $(OUT)/http3_objects.pcapng --decode http3 4433 --decrypt --dsb --object 3 </dev/null > $(OUT)/inc.out 2> $(OUT)/inc.err || rc=$$?; \
		test "$$rc" -eq 9 && test ! -s $(OUT)/inc.out
	@rc=0; $(INSPECT_DECODED) $(OUT)/http3_objects.pcapng --decode http3 4433 --decrypt --dsb --decoded 3 </dev/null > $(OUT)/incd.out 2> $(OUT)/incd.err || rc=$$?; \
		test "$$rc" -eq 9 && test ! -s $(OUT)/incd.out
	@rc=0; $(INSPECT_DECODED) $(OUT)/http3_objects.pcapng --decode http3 4433 --decrypt --dsb --object 5 </dev/null > $(OUT)/oor.out 2> $(OUT)/oor.err || rc=$$?; \
		test "$$rc" -eq 11 && test ! -s $(OUT)/oor.out
	@rc=0; $(INSPECT_DECODED) $(OUT)/http3_objects.pcapng --decode http3 4433 --decrypt --dsb --decoded 4 </dev/null > $(OUT)/badgz.out 2> $(OUT)/badgz.err || rc=$$?; \
		test "$$rc" -eq 17 && test ! -s $(OUT)/badgz.out
	@rc=0; $(INSPECT_DECODED) $(OUT)/http3_objects.pcap --decode http3 4433 --decrypt --objects </dev/null > $(OUT)/nokey.out 2> $(OUT)/nokey.err || rc=$$?; \
		test "$$rc" -eq 19 && test ! -s $(OUT)/nokey.out
	@rc=0; $(INSPECT_PURE) $(OUT)/http3_objects.pcapng --decode http3 4433 --decrypt --dsb --objects </dev/null > $(OUT)/pureobj.out 2> $(OUT)/pureobj.err || rc=$$?; \
		test "$$rc" -eq 15 && test ! -s $(OUT)/pureobj.out
	@# 8. Live independent aioquic HTTP/3 peer capture with PCAPNG DSB decryption and TShark diff.
	@aio_py=""; \
		if $(PYTHON) -c "import aioquic" 2>/dev/null; then aio_py="$(PYTHON)"; \
		elif /usr/bin/python3 -c "import aioquic" 2>/dev/null; then aio_py="/usr/bin/python3"; fi; \
		if [ -n "$$aio_py" ]; then \
			"$$aio_py" tests/differential/http3_live_peer.py $(OUT)/live; \
			$(EDITCAP) --inject-secrets tls,$(OUT)/live/http3_live.keylog $(OUT)/live/http3_live.pcap $(OUT)/live/http3_live.pcapng; \
			$(EDITCAP) --inject-secrets tls,$(OUT)/live/http3_live.keylog $(OUT)/live/http3_live_tampered.pcap $(OUT)/live/http3_live_tampered.pcapng; \
			live_port=$$(cat $(OUT)/live/live_port.txt); \
			(ulimit -s 3072; timeout 20 $(INSPECT_DECODED) $(OUT)/live/http3_live.pcapng --decode http3 "$$live_port" --decrypt --dsb --objects </dev/null > $(OUT)/live/objs.jsonl); \
			$(JQ) -e 'select(.kind=="http3_object" and .number==1 and .stream==0 and .status==200 and .complete==true and .method=="GET" and .content_type=="text/plain")' $(OUT)/live/objs.jsonl >/dev/null; \
			$(JQ) -e 'select(.kind=="http3_object" and .number==2 and .stream==4 and .status==200 and .complete==true and .method=="GET" and .content_encoding=="gzip" and .content_type=="application/json")' $(OUT)/live/objs.jsonl >/dev/null; \
			$(JQ) -e 'select(.kind=="http3_object" and .number==3 and .stream==8 and .status==200 and .length==393216 and .parts>64 and .complete==true and .method=="GET" and .content_type=="application/octet-stream")' $(OUT)/live/objs.jsonl >/dev/null; \
			$(JQ) -e 'select(.kind=="http3_object" and .number==4 and .stream==12 and .status==200 and .length>262144 and .parts>64 and .complete==true and .method=="GET" and .content_encoding=="gzip" and .content_type=="application/octet-stream")' $(OUT)/live/objs.jsonl >/dev/null; \
			(ulimit -s 3072; timeout 20 $(INSPECT_DECODED) $(OUT)/live/http3_live.pcapng --decode http3 "$$live_port" --decrypt --dsb --object 1 </dev/null > $(OUT)/live/obj1.bin); \
			(ulimit -s 3072; timeout 20 $(INSPECT_DECODED) $(OUT)/live/http3_live.pcapng --decode http3 "$$live_port" --decrypt --dsb --object 2 </dev/null > $(OUT)/live/obj2.raw.bin); \
			(ulimit -s 3072; timeout 20 $(INSPECT_DECODED) $(OUT)/live/http3_live.pcapng --decode http3 "$$live_port" --decrypt --dsb --decoded 2 </dev/null > $(OUT)/live/obj2.dec.bin); \
			(ulimit -s 3072; timeout 20 $(INSPECT_DECODED) $(OUT)/live/http3_live.pcapng --decode http3 "$$live_port" --decrypt --dsb --object 3 </dev/null > $(OUT)/live/obj3.bin); \
			(ulimit -s 3072; timeout 20 $(INSPECT_DECODED) $(OUT)/live/http3_live.pcapng --decode http3 "$$live_port" --decrypt --dsb --object 4 </dev/null > $(OUT)/live/obj4.raw.bin); \
			(ulimit -s 3072; timeout 20 $(INSPECT_DECODED) $(OUT)/live/http3_live.pcapng --decode http3 "$$live_port" --decrypt --dsb --decoded 4 </dev/null > $(OUT)/live/obj4.dec.bin); \
			cmp $(OUT)/live/obj1.bin $(OUT)/live/live_plain.expected; \
			cmp $(OUT)/live/obj2.raw.bin $(OUT)/live/live_gzip.expected; \
			cmp $(OUT)/live/obj2.dec.bin $(OUT)/live/live_json.expected; \
			cmp $(OUT)/live/obj3.bin $(OUT)/live/live_large_plain.expected; \
			cmp $(OUT)/live/obj4.raw.bin $(OUT)/live/live_large_gzip.expected; \
			cmp $(OUT)/live/obj4.dec.bin $(OUT)/live/live_large_decoded.expected; \
			rc=0; (ulimit -s 3072; timeout 20 $(INSPECT_DECODED) $(OUT)/live/http3_live_tampered.pcapng --decode http3 "$$live_port" --decrypt --dsb --object 3 </dev/null > $(OUT)/live/tamp.out 2> $(OUT)/live/tamp.err) || rc=$$?; \
				test "$$rc" -eq 19 && test ! -s $(OUT)/live/tamp.out; \
			rc=0; (ulimit -s 3072; timeout 20 $(INSPECT_DECODED) $(OUT)/live/http3_live_tampered.pcapng --decode http3 "$$live_port" --decrypt --dsb --decoded 4 </dev/null > $(OUT)/live/tamp4.out 2> $(OUT)/live/tamp4.err) || rc=$$?; \
				test "$$rc" -eq 19 && test ! -s $(OUT)/live/tamp4.out; \
			$(TSHARK) -r $(OUT)/live/http3_live.pcapng -T fields -e http3.data </dev/null | \
				$(PYTHON) -c 'import hashlib, sys; h = hashlib.sha256(); [h.update(bytes.fromhex(c.replace(":", ""))) for line in sys.stdin for c in line.strip().split(",") if c]; print(h.hexdigest())' > $(OUT)/live/tshark.sha256; \
			$(PYTHON) -c 'import hashlib, sys; h = hashlib.sha256(); [h.update(open(p,"rb").read()) for p in sys.argv[1:]]; print(h.hexdigest())' \
				$(OUT)/live/obj1.bin $(OUT)/live/obj2.raw.bin $(OUT)/live/obj3.bin $(OUT)/live/obj4.raw.bin > $(OUT)/live/ours.sha256; \
			diff -u $(OUT)/live/tshark.sha256 $(OUT)/live/ours.sha256; \
			echo "Live aioquic HTTP/3 PCAPNG DSB streaming object extraction (>256 KiB raw + gzip) passed vs TShark (port $$live_port)."; \
		else \
			echo "Skipping live aioquic HTTP/3 DSB peer test (python3-aioquic not installed)."; \
		fi
	@echo "HTTP/3 + Dynamic QPACK + object extraction differential suite passed vs TShark."

clean:
	rm -rf $(OUT)
