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
	@echo "HTTP/3 + Dynamic QPACK differential suite passed (SETTINGS + QPACK encoder + blocked->unblocked + dynamic HEADERS + DATA + GOAWAY vs TShark)."

clean:
	rm -rf $(OUT)
