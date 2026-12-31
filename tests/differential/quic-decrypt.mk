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
	@for suite in v1_aes128 v1_aes256 v1_chacha v2_aes128; do \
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
	@# 3. Adversarial & refusal paths (fail-closed, zero plaintext released on failure).
	@rc=0; $(INSPECT_PURE) tests/differential/quic.pcap --decode quic 443 --decrypt </dev/null > $(OUT)/pure.out 2> $(OUT)/pure.err || rc=$$?; \
		test "$$rc" -eq 15 && test ! -s $(OUT)/pure.out
	@rc=0; $(INSPECT_DECODED) $(OUT)/tampered_initial.pcap --decode quic 4433 --decrypt </dev/null > $(OUT)/tinit.out 2> $(OUT)/tinit.err || rc=$$?; \
		test "$$rc" -eq 19 && test ! -s $(OUT)/tinit.out
	@rc=0; $(INSPECT_DECODED) $(OUT)/tampered_1rtt.pcap --decode quic 4433 --decrypt --keylog $(OUT)/v1_aes128.keylog </dev/null > $(OUT)/t1rtt.out 2> $(OUT)/t1rtt.err || rc=$$?; \
		test "$$rc" -eq 19 && ! grep -q "GET /quic-ok" $(OUT)/t1rtt.out && ! grep -q "quic_decrypted_summary" $(OUT)/t1rtt.out
	@rc=0; $(INSPECT_DECODED) $(OUT)/v1_aes128.pcap --decode quic 4433 --decrypt --keylog $(OUT)/wrong.keylog </dev/null > $(OUT)/wrong.out 2> $(OUT)/wrong.err || rc=$$?; \
		test "$$rc" -eq 19 && ! grep -q "quic_decrypted_summary" $(OUT)/wrong.out
	@$(EDITCAP) -F pcapng $(OUT)/v1_aes128.pcap $(OUT)/nodsb.pcapng
	@rc=0; $(INSPECT_DECODED) $(OUT)/nodsb.pcapng --decode quic 4433 --decrypt --dsb </dev/null > $(OUT)/nodsb.out 2> $(OUT)/nodsb.err || rc=$$?; \
		test "$$rc" -eq 19 && ! grep -q "quic_decrypted_summary" $(OUT)/nodsb.out
	@rc=0; $(INSPECT_DECODED) $(OUT)/v1_aes128.pcap --decode quic 4433 --decrypt --keylog $(OUT)/does-not-exist.keylog </dev/null > $(OUT)/nofile.out 2> $(OUT)/nofile.err || rc=$$?; \
		test "$$rc" -eq 3 && test ! -s $(OUT)/nofile.out
	@rc=0; $(INSPECT_DECODED) $(OUT)/v1_aes128.pcap --decode quic 4433 --decrypt --bogus </dev/null > $(OUT)/badarg.out 2> $(OUT)/badarg.err || rc=$$?; \
		test "$$rc" -eq 2 && test ! -s $(OUT)/badarg.out
	@echo "QUIC v1/v2 decryption differential suite passed (real quic.pcap + 4 AEAD/version suites keylog+DSB + 7 refusals)."

clean:
	rm -rf $(OUT)
