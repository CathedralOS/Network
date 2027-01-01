# Differential tests for opt-in QUIC v1/v2 decryption (Initial, Handshake, 1-RTT + Key Phase).
# Compares inspect_decoded against TShark on real quic.pcap (no keylog) and generated
# v1/v2 captures across all three TLS 1.3 AEAD suites via --keylog and PCAPNG --dsb.
OMEGA ?= omega
TSHARK ?= tshark
EDITCAP ?= editcap
JQ ?= jq
PYTHON ?= python3
INSPECT_PURE ?= build/inspect/inspect
INSPECT_DECODED ?= build/decoded/inspect_decoded
OUT ?= build/differential/quic-decrypt

.PHONY: check clean

$(INSPECT_PURE):
	timeout 120 $(OMEGA) build --build-dir build/inspect tools/inspect/build.omg </dev/null

$(INSPECT_DECODED):
	timeout 120 $(OMEGA) build --build-dir build/decoded tools/inspect/decoded.omg </dev/null

check: $(INSPECT_PURE) $(INSPECT_DECODED)
	@rm -rf $(OUT) && mkdir -p $(OUT)
	@$(PYTHON) tests/differential/quic_decrypt_gen.py $(OUT)
	@# 1. Real peer capture (tests/differential/quic.pcap): QUIC v1 + v2 Initial packets WITHOUT keylog vs TShark.
	@(ulimit -s 3072; timeout 20 $(INSPECT_DECODED) tests/differential/quic.pcap --decode quic 443 --decrypt </dev/null > $(OUT)/real.jsonl)
	@$(JQ) -r 'select(.kind=="quic_decrypted_packet") | "\(.packet)\t\(.quic_version)\t\(.packet_number)"' $(OUT)/real.jsonl > $(OUT)/real.ours
	@$(TSHARK) -r tests/differential/quic.pcap -T fields -e frame.number -e quic.version -e quic.packet_number </dev/null | \
		$(PYTHON) -c 'import sys; [print(p[0], int(p[1].split(",")[0], 0), p[2], sep="\t") for line in sys.stdin if len((p := line.rstrip("\n").split("\t"))) >= 3 and p[2]]' > $(OUT)/real.tshark
	@diff -u $(OUT)/real.tshark $(OUT)/real.ours
	@test "$$($(JQ) -c 'select(.kind=="quic_tls_handshake" and .handshake_type=="client_hello" and .sni=="localhost" and .alpn=="h3")' $(OUT)/real.jsonl | wc -l)" -eq 2
	@$(JQ) -e 'select(.kind=="quic_decrypted_summary" and .connections==2 and .initial_decrypted==6 and .encrypted_skipped==10)' $(OUT)/real.jsonl >/dev/null
	@# 2. Generated QUIC v1 (AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305) + QUIC v2 (AES-128-GCM):
	@#    Initial + Handshake + 1-RTT (Key Phase 0 & 1) via BOTH --keylog and PCAPNG --dsb vs TShark.
	@set -e; for suite in v1_aes128 v1_aes256 v1_chacha v2_aes128; do \
		$(EDITCAP) --inject-secrets tls,$(OUT)/$$suite.keylog $(OUT)/$$suite.pcap $(OUT)/$$suite.pcapng; \
		(ulimit -s 3072; timeout 20 $(INSPECT_DECODED) $(OUT)/$$suite.pcap --decode quic 4433 --decrypt --keylog $(OUT)/$$suite.keylog </dev/null > $(OUT)/$$suite.kl.jsonl); \
		(ulimit -s 3072; timeout 20 $(INSPECT_DECODED) $(OUT)/$$suite.pcapng --decode quic 4433 --decrypt --dsb </dev/null > $(OUT)/$$suite.dsb.jsonl); \
		diff -u $(OUT)/$$suite.kl.jsonl $(OUT)/$$suite.dsb.jsonl; \
		$(JQ) -e 'select(.kind=="quic_decrypted_summary" and .connections==1 and .initial_decrypted==3 and .handshake_decrypted==2 and .app_decrypted==3 and .encrypted_skipped==0 and .stream_bytes==35)' $(OUT)/$$suite.kl.jsonl >/dev/null; \
		$(JQ) -e 'select(.kind=="quic_decrypted_packet" and .packet_type=="1rtt" and .packet_number==3 and .key_phase==1)' $(OUT)/$$suite.kl.jsonl >/dev/null; \
		$(JQ) -e 'select(.kind=="quic_decrypted_frame" and .frame_name=="HANDSHAKE_DONE")' $(OUT)/$$suite.kl.jsonl >/dev/null; \
		$(JQ) -e 'select(.kind=="quic_decrypted_frame" and .frame_name=="CONNECTION_CLOSE_APP" and .error_code==0 and .length==4)' $(OUT)/$$suite.kl.jsonl >/dev/null; \
		$(JQ) -e 'select(.kind=="quic_tls_handshake" and .handshake_type=="client_hello" and .sni=="quic.example.test" and .alpn=="h3")' $(OUT)/$$suite.kl.jsonl >/dev/null; \
		$(JQ) -e 'select(.kind=="quic_tls_handshake" and .handshake_type=="encrypted_extensions" and .alpn=="h2")' $(OUT)/$$suite.kl.jsonl >/dev/null; \
		$(JQ) -r 'select(.kind=="quic_decrypted_packet") | "\(.packet)\t\(.packet_number)"' $(OUT)/$$suite.kl.jsonl > $(OUT)/$$suite.pns.ours; \
		$(TSHARK) -r $(OUT)/$$suite.pcapng -T fields -e frame.number -e quic.packet_number </dev/null | \
			awk -F'\t' '{ n=split($$2, a, ","); for (i=1; i<=n; i++) if (a[i] != "") print $$1 "\t" a[i] }' > $(OUT)/$$suite.pns.tshark; \
		diff -u $(OUT)/$$suite.pns.tshark $(OUT)/$$suite.pns.ours; \
		$(JQ) -r 'select(.kind=="quic_decrypted_frame" and .frame_name=="STREAM") | "\(.packet)\t\(.stream_id)\t\(.length)\t\(.fin)"' $(OUT)/$$suite.kl.jsonl > $(OUT)/$$suite.streams.ours; \
		$(TSHARK) -r $(OUT)/$$suite.pcap -o tls.keylog_file:$(OUT)/$$suite.keylog -T fields -e frame.number -e quic.stream.stream_id -e quic.stream.length -e quic.stream.fin </dev/null | \
			awk -F'\t' '$$2 != "" { print $$1 "\t" $$2 "\t" $$3 "\t" tolower($$4) }' > $(OUT)/$$suite.streams.tshark; \
		diff -u $(OUT)/$$suite.streams.tshark $(OUT)/$$suite.streams.ours; \
	done
	@# 3. QUIC v1/v2 0-RTT + Retry keylog & DSB decryption across all 4 AEAD/version suites vs TShark.
	@set -e; for suite in v1_aes128 v1_aes256 v1_chacha v2_aes128; do \
		case="$${suite}_0rtt_retry"; \
		$(EDITCAP) --inject-secrets tls,$(OUT)/$$case.keylog $(OUT)/$$case.pcap $(OUT)/$$case.pcapng; \
		(ulimit -s 3072; timeout 20 $(INSPECT_DECODED) $(OUT)/$$case.pcap --decode quic 4433 --decrypt --keylog $(OUT)/$$case.keylog </dev/null > $(OUT)/$$case.kl.jsonl); \
		(ulimit -s 3072; timeout 20 $(INSPECT_DECODED) $(OUT)/$$case.pcapng --decode quic 4433 --decrypt --dsb </dev/null > $(OUT)/$$case.dsb.jsonl); \
		diff -u $(OUT)/$$case.kl.jsonl $(OUT)/$$case.dsb.jsonl; \
		$(JQ) -e 'select(.kind=="quic_decrypted_summary" and .connections==1 and .initial_decrypted==3 and .zero_rtt_decrypted==2 and .handshake_decrypted==2 and .app_decrypted==2 and .retry_packets==1 and .encrypted_skipped==0 and .stream_bytes==58)' $(OUT)/$$case.kl.jsonl >/dev/null; \
		$(JQ) -e 'select(.kind=="quic_retry" and .packet==2 and .token_length==24 and .integrity_verified==true)' $(OUT)/$$case.kl.jsonl >/dev/null; \
		$(JQ) -e 'select(.kind=="quic_decrypted_packet" and .packet==1 and .packet_type=="0rtt" and .packet_number==0)' $(OUT)/$$case.kl.jsonl >/dev/null; \
		$(JQ) -e 'select(.kind=="quic_decrypted_packet" and .packet==3 and .packet_type=="0rtt" and .packet_number==1)' $(OUT)/$$case.kl.jsonl >/dev/null; \
		$(JQ) -e 'select(.kind=="quic_decrypted_packet" and .packet==5 and .packet_type=="1rtt" and .packet_number==2)' $(OUT)/$$case.kl.jsonl >/dev/null; \
		$(JQ) -e 'select(.kind=="quic_tls_handshake" and .handshake_type=="encrypted_extensions" and .alpn=="h3")' $(OUT)/$$case.kl.jsonl >/dev/null; \
		$(JQ) -r 'select(.kind=="quic_decrypted_packet") | "\(.packet)\t\(.packet_number)"' $(OUT)/$$case.kl.jsonl > $(OUT)/$$case.pns.ours; \
		$(JQ) -r 'select(.kind=="quic_decrypted_frame" and .frame_name=="STREAM") | "\(.packet)\t\(.stream_id)\t\(.length)\t\(.fin)"' $(OUT)/$$case.kl.jsonl > $(OUT)/$$case.streams.ours; \
		if [ "$$suite" != "v1_chacha" ]; then \
			$(TSHARK) -r $(OUT)/$$case.pcapng -T fields -e frame.number -e quic.packet_number </dev/null | \
				awk -F'\t' '{ n=split($$2, a, ","); for (i=1; i<=n; i++) if (a[i] != "") print $$1 "\t" a[i] }' > $(OUT)/$$case.pns.tshark; \
			diff -u $(OUT)/$$case.pns.tshark $(OUT)/$$case.pns.ours; \
			$(TSHARK) -r $(OUT)/$$case.pcap -o tls.keylog_file:$(OUT)/$$case.keylog -T fields -e frame.number -e quic.stream.stream_id -e quic.stream.length -e quic.stream.fin </dev/null | \
				awk -F'\t' '$$2 != "" { print $$1 "\t" $$2 "\t" $$3 "\t" tolower($$4) }' > $(OUT)/$$case.streams.tshark; \
			diff -u $(OUT)/$$case.streams.tshark $(OUT)/$$case.streams.ours; \
		else \
			$(JQ) -e 'select(.kind=="quic_decrypted_frame" and .packet==1 and .packet_type=="0rtt" and .frame_name=="STREAM" and .stream_id==0 and .length==14 and .fin==true)' $(OUT)/$$case.kl.jsonl >/dev/null; \
			$(JQ) -e 'select(.kind=="quic_decrypted_frame" and .packet==3 and .packet_type=="0rtt" and .frame_name=="STREAM" and .stream_id==4 and .length==17 and .fin==true)' $(OUT)/$$case.kl.jsonl >/dev/null; \
			$(TSHARK) -2 -r $(OUT)/$$case.pcap -o tls.keylog_file:$(OUT)/$$case.keylog -T fields -e frame.number -e quic.stream.stream_id -e quic.stream.length -e quic.stream.fin </dev/null | \
				awk -F'\t' '$$1 >= 5 && $$2 != "" { print $$1 "\t" $$2 "\t" $$3 "\t" tolower($$4) }' > $(OUT)/$$case.streams.tshark; \
			awk -F'\t' '$$1 >= 5' $(OUT)/$$case.streams.ours > $(OUT)/$$case.streams.ours.1rtt; \
			diff -u $(OUT)/$$case.streams.tshark $(OUT)/$$case.streams.ours.1rtt; \
		fi; \
	done
	@# 4. Multi-generation 1-RTT Key Phase rotation (gen 0 -> 1 -> 2 -> delayed gen 1 -> gen 3) via --keylog & --dsb vs TShark.
	@set -e; for suite in v1_aes128 v1_aes256 v1_chacha v2_aes128; do \
		case="$${suite}_multigen_ku"; \
		$(EDITCAP) --inject-secrets tls,$(OUT)/$$case.keylog $(OUT)/$$case.pcap $(OUT)/$$case.pcapng; \
		(ulimit -s 3072; timeout 20 $(INSPECT_DECODED) $(OUT)/$$case.pcap --decode quic 4433 --decrypt --keylog $(OUT)/$$case.keylog </dev/null > $(OUT)/$$case.kl.jsonl); \
		(ulimit -s 3072; timeout 20 $(INSPECT_DECODED) $(OUT)/$$case.pcapng --decode quic 4433 --decrypt --dsb </dev/null > $(OUT)/$$case.dsb.jsonl); \
		diff -u $(OUT)/$$case.kl.jsonl $(OUT)/$$case.dsb.jsonl; \
		$(JQ) -e 'select(.kind=="quic_decrypted_summary" and .connections==1 and .initial_decrypted==3 and .handshake_decrypted==2 and .app_decrypted==9 and .key_updates==6 and .encrypted_skipped==0 and .stream_bytes==54)' $(OUT)/$$case.kl.jsonl >/dev/null; \
		$(JQ) -e 'select(.kind=="quic_decrypted_packet" and .packet==8 and .direction=="client" and .key_phase==0 and .key_generation==2)' $(OUT)/$$case.kl.jsonl >/dev/null; \
		$(JQ) -e 'select(.kind=="quic_decrypted_packet" and .packet==9 and .direction=="client" and .key_phase==1 and .key_generation==1 and .packet_number==3)' $(OUT)/$$case.kl.jsonl >/dev/null; \
		$(JQ) -e 'select(.kind=="quic_decrypted_frame" and .packet==9 and .frame_name=="STREAM" and .stream_id==12 and .length==6 and .fin==true)' $(OUT)/$$case.kl.jsonl >/dev/null; \
		$(JQ) -e 'select(.kind=="quic_decrypted_packet" and .packet==11 and .direction=="client" and .key_phase==1 and .key_generation==3)' $(OUT)/$$case.kl.jsonl >/dev/null; \
		$(JQ) -e 'select(.kind=="quic_decrypted_packet" and .packet==12 and .direction=="server" and .key_phase==1 and .key_generation==3)' $(OUT)/$$case.kl.jsonl >/dev/null; \
		$(JQ) -r 'select(.kind=="quic_decrypted_packet") | "\(.packet)\t\(.packet_number)"' $(OUT)/$$case.kl.jsonl > $(OUT)/$$case.pns.ours; \
		$(TSHARK) -r $(OUT)/$$case.pcapng -T fields -e frame.number -e quic.packet_number </dev/null | \
			awk -F'\t' '{ n=split($$2, a, ","); for (i=1; i<=n; i++) if (a[i] != "") print $$1 "\t" a[i] }' > $(OUT)/$$case.pns.tshark; \
		diff -u $(OUT)/$$case.pns.tshark $(OUT)/$$case.pns.ours; \
		$(JQ) -r 'select(.kind=="quic_decrypted_frame" and .frame_name=="STREAM" and .packet!=9) | "\(.packet)\t\(.stream_id)\t\(.length)\t\(.fin)"' $(OUT)/$$case.kl.jsonl > $(OUT)/$$case.streams.ours; \
		$(TSHARK) -r $(OUT)/$$case.pcap -o tls.keylog_file:$(OUT)/$$case.keylog -T fields -e frame.number -e quic.stream.stream_id -e quic.stream.length -e quic.stream.fin </dev/null | \
			awk -F'\t' '$$2 != "" && $$1 != 9 { print $$1 "\t" $$2 "\t" $$3 "\t" tolower($$4) }' > $(OUT)/$$case.streams.tshark; \
		diff -u $(OUT)/$$case.streams.tshark $(OUT)/$$case.streams.ours; \
	done
	@# 5. Adversarial & refusal paths (fail-closed, zero plaintext released on failure).
	@rc=0; $(INSPECT_PURE) tests/differential/quic.pcap --decode quic 443 --decrypt </dev/null > $(OUT)/pure.out 2> $(OUT)/pure.err || rc=$$?; \
		test "$$rc" -eq 15 && test ! -s $(OUT)/pure.out
	@rc=0; $(INSPECT_DECODED) $(OUT)/tampered_initial.pcap --decode quic 4433 --decrypt </dev/null > $(OUT)/tinit.out 2> $(OUT)/tinit.err || rc=$$?; \
		test "$$rc" -eq 19 && test ! -s $(OUT)/tinit.out
	@rc=0; $(INSPECT_DECODED) $(OUT)/tampered_1rtt.pcap --decode quic 4433 --decrypt --keylog $(OUT)/v1_aes128.keylog </dev/null > $(OUT)/t1rtt.out 2> $(OUT)/t1rtt.err || rc=$$?; \
		test "$$rc" -eq 19 && ! grep -q "GET /quic-ok" $(OUT)/t1rtt.out && ! grep -q "quic_decrypted_summary" $(OUT)/t1rtt.out
	@rc=0; $(INSPECT_DECODED) $(OUT)/tampered_0rtt.pcap --decode quic 4433 --decrypt --keylog $(OUT)/v1_aes128_0rtt_retry.keylog </dev/null > $(OUT)/t0rtt.out 2> $(OUT)/t0rtt.err || rc=$$?; \
		test "$$rc" -eq 19 && ! grep -q "EARLY-0RTT-GET" $(OUT)/t0rtt.out && ! grep -q "quic_decrypted_summary" $(OUT)/t0rtt.out
	@rc=0; $(INSPECT_DECODED) $(OUT)/tampered_retry.pcap --decode quic 4433 --decrypt --keylog $(OUT)/v1_aes128_0rtt_retry.keylog </dev/null > $(OUT)/tretry.out 2> $(OUT)/tretry.err || rc=$$?; \
		test "$$rc" -eq 19 && ! grep -q "quic_retry" $(OUT)/tretry.out && ! grep -q "quic_decrypted_summary" $(OUT)/tretry.out
	@rc=0; $(INSPECT_DECODED) $(OUT)/tampered_ku_flip.pcap --decode quic 4433 --decrypt --keylog $(OUT)/v1_aes128_multigen_ku.keylog </dev/null > $(OUT)/tku.out 2> $(OUT)/tku.err || rc=$$?; \
		test "$$rc" -eq 19 && ! grep -q '"key_generation":2' $(OUT)/tku.out && ! grep -q "quic_decrypted_summary" $(OUT)/tku.out
	@rc=0; $(INSPECT_DECODED) $(OUT)/v1_aes128_0rtt_retry.pcap --decode quic 4433 --decrypt --keylog $(OUT)/no_early_secret.keylog </dev/null > $(OUT)/noearly.out 2> $(OUT)/noearly.err || rc=$$?; \
		test "$$rc" -eq 19 && ! grep -q "quic_decrypted_summary" $(OUT)/noearly.out
	@rc=0; $(INSPECT_DECODED) $(OUT)/v1_aes128.pcap --decode quic 4433 --decrypt --keylog $(OUT)/wrong.keylog </dev/null > $(OUT)/wrong.out 2> $(OUT)/wrong.err || rc=$$?; \
		test "$$rc" -eq 19 && ! grep -q "quic_decrypted_summary" $(OUT)/wrong.out
	@$(EDITCAP) -F pcapng $(OUT)/v1_aes128.pcap $(OUT)/nodsb.pcapng
	@rc=0; $(INSPECT_DECODED) $(OUT)/nodsb.pcapng --decode quic 4433 --decrypt --dsb </dev/null > $(OUT)/nodsb.out 2> $(OUT)/nodsb.err || rc=$$?; \
		test "$$rc" -eq 19 && ! grep -q "quic_decrypted_summary" $(OUT)/nodsb.out
	@rc=0; $(INSPECT_DECODED) $(OUT)/v1_aes128.pcap --decode quic 4433 --decrypt --keylog $(OUT)/does-not-exist.keylog </dev/null > $(OUT)/nofile.out 2> $(OUT)/nofile.err || rc=$$?; \
		test "$$rc" -eq 3 && test ! -s $(OUT)/nofile.out
	@rc=0; $(INSPECT_DECODED) $(OUT)/v1_aes128.pcap --decode quic 4433 --decrypt --bogus </dev/null > $(OUT)/badarg.out 2> $(OUT)/badarg.err || rc=$$?; \
		test "$$rc" -eq 2 && test ! -s $(OUT)/badarg.out
	@# 6. Live independent aioquic 4-gen Key Update (0->1->0->1) + 0-RTT session-ticket resumption capture vs TShark.
	@set -e; aio_py=""; \
		if $(PYTHON) -c "import aioquic" 2>/dev/null; then aio_py="$(PYTHON)"; \
		elif /usr/bin/python3 -c "import aioquic" 2>/dev/null; then aio_py="/usr/bin/python3"; fi; \
		if [ -n "$$aio_py" ]; then \
			"$$aio_py" tests/differential/quic_live_0rtt_ku_peer.py $(OUT)/live_0rtt_ku; \
			$(EDITCAP) --inject-secrets tls,$(OUT)/live_0rtt_ku/live_0rtt_ku.keylog $(OUT)/live_0rtt_ku/live_0rtt_ku.pcap $(OUT)/live_0rtt_ku/live_0rtt_ku.pcapng; \
			live_port=$$(cat $(OUT)/live_0rtt_ku/live_port.txt); \
			(ulimit -s 3072; timeout 20 $(INSPECT_DECODED) $(OUT)/live_0rtt_ku/live_0rtt_ku.pcap --decode quic "$$live_port" --decrypt --keylog $(OUT)/live_0rtt_ku/live_0rtt_ku.keylog </dev/null > $(OUT)/live_0rtt_ku/kl.jsonl); \
			(ulimit -s 3072; timeout 20 $(INSPECT_DECODED) $(OUT)/live_0rtt_ku/live_0rtt_ku.pcapng --decode quic "$$live_port" --decrypt --dsb </dev/null > $(OUT)/live_0rtt_ku/dsb.jsonl); \
			diff -u $(OUT)/live_0rtt_ku/kl.jsonl $(OUT)/live_0rtt_ku/dsb.jsonl; \
			$(JQ) -e 'select(.kind=="quic_decrypted_summary" and .connections==2 and .zero_rtt_decrypted>=1 and .key_updates>=6 and .encrypted_skipped==0)' $(OUT)/live_0rtt_ku/dsb.jsonl >/dev/null; \
			$(JQ) -e 'select(.kind=="quic_decrypted_packet" and .connection==1 and .direction=="client" and .key_generation==3 and .key_phase==1)' $(OUT)/live_0rtt_ku/dsb.jsonl >/dev/null; \
			$(JQ) -e 'select(.kind=="quic_decrypted_packet" and .connection==1 and .direction=="server" and .key_generation==3 and .key_phase==1)' $(OUT)/live_0rtt_ku/dsb.jsonl >/dev/null; \
			$(JQ) -e 'select(.kind=="quic_decrypted_packet" and .connection==2 and .packet_type=="0rtt")' $(OUT)/live_0rtt_ku/dsb.jsonl >/dev/null; \
			(ulimit -s 3072; timeout 20 $(INSPECT_DECODED) $(OUT)/live_0rtt_ku/live_0rtt_ku.pcapng --decode http3 "$$live_port" --decrypt --dsb --objects </dev/null > $(OUT)/live_0rtt_ku/objs.jsonl); \
			test "$$($(JQ) -c 'select(.kind=="http3_object" and .complete==true and .status==200)' $(OUT)/live_0rtt_ku/objs.jsonl | wc -l)" -eq 6; \
			rm -f $(OUT)/live_0rtt_ku/all_objs.bin; \
			for idx in 1 2 3 4 5 6; do \
				(ulimit -s 3072; timeout 20 $(INSPECT_DECODED) $(OUT)/live_0rtt_ku/live_0rtt_ku.pcapng --decode http3 "$$live_port" --decrypt --dsb --object "$$idx" </dev/null >> $(OUT)/live_0rtt_ku/all_objs.bin); \
			done; \
			$(TSHARK) -r $(OUT)/live_0rtt_ku/live_0rtt_ku.pcapng -T fields -e http3.data </dev/null | \
				$(PYTHON) -c 'import hashlib, sys; h = hashlib.sha256(); [h.update(bytes.fromhex(c.replace(":", ""))) for line in sys.stdin for c in line.strip().split(",") if c]; print(h.hexdigest())' > $(OUT)/live_0rtt_ku/tshark.sha256; \
			$(PYTHON) -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' $(OUT)/live_0rtt_ku/all_objs.bin > $(OUT)/live_0rtt_ku/ours.sha256; \
			diff -u $(OUT)/live_0rtt_ku/tshark.sha256 $(OUT)/live_0rtt_ku/ours.sha256; \
			echo "Live aioquic 4-gen Key Update + 0-RTT session-ticket resumption passed vs TShark (port $$live_port)."; \
		else \
			echo "Skipping live aioquic 0-RTT/multi-gen KU test (python3-aioquic not installed)."; \
		fi
	@echo "QUIC v1/v2 decryption differential suite passed (real quic.pcap + 4 standard + 4 0-RTT/Retry + 4 multigen-KU + live aioquic 0-RTT/KU + 11 refusals)."

clean:
	rm -rf $(OUT)
