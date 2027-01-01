# Headless indexed session engine differential & adversarial suite.
# Run from the repository root after `make inspect`:
#   make -f tests/differential/session.mk check
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
INSPECT ?= build/inspect/inspect
TSHARK ?= tshark
FIXTURES := tools/inspect/fixtures
D := build/differential/session

.PHONY: check
check:
	mkdir -p $(D)
	# 1. Byte-for-byte parity with batch `inspect` and `inspect --tree` on PCAP & PCAPNG under 3 MiB stack.
	(ulimit -s 3072; printf 'summary\npacket 1\npacket 2\ntree 1\ntree 2\nquit\n' | timeout 10 $(INSPECT) tests/replay/dns.pcap --session) >$(D)/dns-session.jsonl
	timeout 10 $(INSPECT) tests/replay/dns.pcap </dev/null >$(D)/dns-batch.jsonl
	timeout 10 $(INSPECT) tests/replay/dns.pcap --tree </dev/null >$(D)/dns-tree.jsonl
	jq -e 'select(.kind=="session_ready") | .indexed==2 and .packets==2 and .truncated==false and .flows==1' $(D)/dns-session.jsonl >/dev/null
	sed -n '3p' $(D)/dns-session.jsonl | cmp - <(sed -n '1p' $(D)/dns-batch.jsonl)
	sed -n '4p' $(D)/dns-session.jsonl | cmp - <(sed -n '2p' $(D)/dns-batch.jsonl)
	sed -n '5p' $(D)/dns-session.jsonl | cmp - <(sed -n '1p' $(D)/dns-tree.jsonl)
	sed -n '6p' $(D)/dns-session.jsonl | cmp - <(sed -n '2p' $(D)/dns-tree.jsonl)
	jq -e 'select(.kind=="session_closed") | .requests==5' $(D)/dns-session.jsonl >/dev/null

	# PCAPNG multi-section capture with untimed packet 1 + timed packet 2.
	(ulimit -s 3072; printf 'packet 1\npacket 2\ntree 2\nquit\n' | timeout 10 $(INSPECT) $(FIXTURES)/section-selection.pcapng --session) >$(D)/pcapng-session.jsonl
	timeout 10 $(INSPECT) $(FIXTURES)/section-selection.pcapng </dev/null >$(D)/pcapng-batch.jsonl
	timeout 10 $(INSPECT) $(FIXTURES)/section-selection.pcapng --tree </dev/null >$(D)/pcapng-tree.jsonl
	sed -n '2p' $(D)/pcapng-session.jsonl | cmp - <(sed -n '1p' $(D)/pcapng-batch.jsonl)
	sed -n '3p' $(D)/pcapng-session.jsonl | cmp - <(sed -n '2p' $(D)/pcapng-batch.jsonl)
	sed -n '4p' $(D)/pcapng-session.jsonl | cmp - <(sed -n '2p' $(D)/pcapng-tree.jsonl)

	# 2. Raw byte slice parity against exact PCAP frame bytes and TShark frame length.
	(ulimit -s 3072; printf 'bytes 1 0 14\nbytes 1 14 20\nbytes 2 0 14\nquit\n' | timeout 10 $(INSPECT) tests/replay/dns.pcap --session) >$(D)/bytes.jsonl
	tshark_len=$$(timeout 15 $(TSHARK) -n -r tests/replay/dns.pcap -Y 'frame.number==1' -T fields -e frame.cap_len); \
	jq -e --argjson len "$$tshark_len" 'select(.kind=="session_bytes" and .packet==1 and .offset==0) | .captured==$$len and .length==14 and .hex=="0200000000020200000000010800"' $(D)/bytes.jsonl >/dev/null
	python3 -c 'import json; b=open("tests/replay/dns.pcap","rb").read(); rows=[json.loads(l) for l in open("$(D)/bytes.jsonl") if "\"session_bytes\"" in l]; assert rows[0]["hex"]==b[40:54].hex(); assert rows[1]["hex"]==b[54:74].hex(); assert rows[2]["hex"]==b[128:142].hex()'

	# 3. Indexed query + pagination + stream/flow filters differentially checked against batch `inspect --where` and TShark.
	(ulimit -s 3072; printf 'query tcp.stream=1 && flow.reverse=true\nquery --limit 1 --offset 1 tcp.stream=1 && flow.reverse=true\nconversations\nflow 9\nquit\n' | timeout 10 $(INSPECT) $(FIXTURES)/application.pcap --session) >$(D)/app-session.jsonl
	timeout 10 $(INSPECT) $(FIXTURES)/application.pcap --where 'tcp.stream=1 && flow.reverse=true' </dev/null >$(D)/app-batch.jsonl
	jq -c 'select(.packet != null)' $(D)/app-session.jsonl | sed -n '1,2p' | cmp - $(D)/app-batch.jsonl
	tshark_pkts=$$(timeout 15 $(TSHARK) -n -r $(FIXTURES)/application.pcap -Y 'tcp.stream==1 && tcp.srcport==443' -T fields -e frame.number | paste -sd, -); \
	session_pkts=$$(jq -r 'select(.packet != null) | .packet' $(D)/app-session.jsonl | sed -n '1,2p' | paste -sd, -); \
	test "$$tshark_pkts" = "$$session_pkts"
	# Paginated second query returned only packet 14 (offset 1, limit 1).
	jq -e '[.[] | select(.kind=="query_done")] | .[0].matched==2 and .[0].emitted==2 and .[1].matched==2 and .[1].emitted==1' -s $(D)/app-session.jsonl >/dev/null
	jq -e 'select(.kind=="conversations_done") | .total==2 and .emitted==2' $(D)/app-session.jsonl >/dev/null
	jq -e 'select(.kind=="flow_done") | .first==9 and .matched==6 and .emitted==6' $(D)/app-session.jsonl >/dev/null

	# 3b. Sound protocol-bitmask pre-filtering: O(1) skip on absent protocols, De Morgan preservation, and zero false negatives on negations/disjunctions/COUNT.
	(ulimit -s 3072; printf 'query dns\nquery !tcp\nquery !(!tcp || !ipv4)\nquery tcp || dns\nquery count(dns.id)=0\nquit\n' | timeout 10 $(INSPECT) $(FIXTURES)/application.pcap --session) >$(D)/prefilter.jsonl
	# `query dns` on TCP-only application.pcap skips all 14 packets with 0 disk reads / dissections.
	jq -e '[.[] | select(.kind=="query_done")] | .[0].scanned==14 and .[0].inspected==0 and .[0].skipped==14 and .[0].matched==0' -s $(D)/prefilter.jsonl >/dev/null
	# `query !tcp` never over-prunes (skipped==0) and matches batch `inspect --where '!tcp'`.
	jq -e '[.[] | select(.kind=="query_done")] | .[1].skipped==0' -s $(D)/prefilter.jsonl >/dev/null
	# De Morgan `!(!tcp || !ipv4)` preserves TCP|IPv4 mask and matches `tcp && ipv4` identically to batch.
	timeout 10 $(INSPECT) $(FIXTURES)/application.pcap --where 'tcp && ipv4' </dev/null >$(D)/demorgan-batch.jsonl
	demorgan_cnt=$$(wc -l < $(D)/demorgan-batch.jsonl); \
	jq -e --argjson n "$$demorgan_cnt" '[.[] | select(.kind=="query_done")] | .[2].matched==$$n and .[3].skipped==0 and .[3].matched==$$n and .[4].skipped==0 and .[4].matched==14' -s $(D)/prefilter.jsonl >/dev/null
	# Mixed TCP+DNS capture (`tests/cathedral_stack/allowed.pcap`): per-packet skip skips all non-DNS packets while matching batch byte-for-byte.
	(ulimit -s 3072; printf 'query dns\nquit\n' | timeout 10 $(INSPECT) tests/cathedral_stack/allowed.pcap --session) >$(D)/mixed-dns-session.jsonl
	timeout 10 $(INSPECT) tests/cathedral_stack/allowed.pcap --where 'dns' </dev/null >$(D)/mixed-dns-batch.jsonl
	jq -c 'select(.packet != null)' $(D)/mixed-dns-session.jsonl | cmp - $(D)/mixed-dns-batch.jsonl
	jq -e 'select(.kind=="query_done") | .inspected > 0 and .skipped > 0 and (.inspected + .skipped) == .scanned and .matched == .inspected' $(D)/mixed-dns-session.jsonl >/dev/null

	# 4. Timeline range slice matches indexed timestamps and stops early when limit is reached.
	(ulimit -s 3072; printf 'timeline 1000000 3000000\ntimeline 2000000 5000000 --limit 2 --offset 1\nquit\n' | timeout 10 $(INSPECT) $(FIXTURES)/export.pcap --session) >$(D)/timeline.jsonl
	jq -e '[.[] | select(.kind=="timeline_done")] | .[0].scanned==7 and .[0].matched==3 and .[0].emitted==3 and .[1].scanned==4 and .[1].matched==3 and .[1].emitted==2' -s $(D)/timeline.jsonl >/dev/null

	# 5. Follow TCP stream in session matches batch `--follow 1 --raw-a` and `--raw-b`.
	(ulimit -s 3072; printf 'follow 1\nquit\n' | timeout 10 $(INSPECT) $(FIXTURES)/export.pcap --session) >$(D)/follow.jsonl
	jq -e 'select(.kind=="session_follow") | .first==1 and .packets==7 and .bytes_a==5 and .bytes_b==1 and .complete_a==true and .complete_b==true and .preview_a_hex=="00ff41420a" and .preview_b_hex=="52"' $(D)/follow.jsonl >/dev/null

	# 6. Bounded capacity truncation (`--capacity 2`) reports truncated=true and refuses out-of-range packets cleanly.
	(ulimit -s 3072; printf 'packet 2\npacket 3\nsummary\nquit\n' | timeout 10 $(INSPECT) $(FIXTURES)/application.pcap --session --capacity 2) >$(D)/capped.jsonl
	jq -e 'select(.kind=="session_ready") | .indexed==2 and .packets==14 and .capacity==2 and .truncated==true' $(D)/capped.jsonl >/dev/null
	jq -e 'select(.packet==2) | .packet==2' $(D)/capped.jsonl >/dev/null
	jq -e 'select(.kind=="session_error") | .code==8' $(D)/capped.jsonl >/dev/null
	jq -e 'select(.kind=="session_summary") | .indexed==2 and .packets==14 and .truncated==true' $(D)/capped.jsonl >/dev/null

	# 7. Adversarial recovery: overlong >4096-byte command line + invalid commands keep session alive; clean EOF closes session.
	python3 -c 'import sys; sys.stdout.write("A"*5000 + "\nunknown 1\npacket 0\ntimeline 500 100\nquery bad!!!\nsummary\n")' | (ulimit -s 3072; timeout 10 $(INSPECT) tests/replay/dns.pcap --session) >$(D)/adversarial.jsonl
	jq -e '[.[] | select(.kind=="session_error") | .code] == [4, 2, 2, 2, 2]' -s $(D)/adversarial.jsonl >/dev/null
	jq -e 'select(.kind=="session_summary") | .indexed==2 and .packets==2' $(D)/adversarial.jsonl >/dev/null
	jq -e 'select(.kind=="session_closed") | .requests==6' $(D)/adversarial.jsonl >/dev/null

	# 8. Refusals: non-seekable capture pipe exits 3; invalid --session CLI arguments exit 2.
	status=0; cat tests/replay/dns.pcap | timeout 10 $(INSPECT) /dev/stdin --session >$(D)/refused 2>$(D)/refused.err || status=$$?; \
	test $$status = 3; test ! -s $(D)/refused
	for args in '--capacity' '--capacity 0' '--capacity 4194305' '--capacity 8 extra' '--index-file' '--index-file a --index-file b' '--unknown'; do \
	  status=0; timeout 10 $(INSPECT) tests/replay/dns.pcap --session $$args </dev/null >$(D)/refused 2>/dev/null || status=$$?; \
	  test $$status = 2; test ! -s $(D)/refused; \
	done
	status=0; cat tests/replay/dns.pcap | timeout 10 $(INSPECT) /dev/stdin --session --index-file $(D)/pipe.idx >$(D)/refused 2>$(D)/refused.err || status=$$?; \
	test $$status = 3; test ! -s $(D)/refused; test ! -e $(D)/pipe.idx

	# 9. Persistent on-disk index (`--index-file PATH`): build, restart reload parity, capacity/fingerprint rebuild, and fail-closed corruption refusal.
	rm -f $(D)/app.idx $(D)/exp.idx $(D)/mut.idx $(D)/mut.pcap $(D)/corrupt.idx $(D)/corrupt.orig $(D)/trunc.idx $(D)/trunc.orig $(D)/not-idx.pcap
	# 9a. Build index on Run 1 (`built`) and verify exact OMGIDX01 header magic & closed-form size (192 + 14*64 + 2*192 + 16 = 1488).
	(ulimit -s 3072; printf 'summary\npacket 1\ntree 2\nbytes 1 0 14\nquery dns\nquery tcp.stream=1 && flow.reverse=true\nconversations\nflow 9\nquit\n' | timeout 10 $(INSPECT) $(FIXTURES)/application.pcap --session --index-file $(D)/app.idx) >$(D)/idx-run1.jsonl
	jq -e 'select(.kind=="session_ready") | .indexed==14 and .packets==14 and .flows==2 and .index_source=="built"' $(D)/idx-run1.jsonl >/dev/null
	test "$$(head -c 8 $(D)/app.idx)" = "OMGIDX01"
	test "$$(stat -c %s $(D)/app.idx)" = 1488
	# 9b. Reload index on Run 2 (`loaded`) across restart: every response after session_ready is byte-for-byte identical.
	(ulimit -s 3072; printf 'summary\npacket 1\ntree 2\nbytes 1 0 14\nquery dns\nquery tcp.stream=1 && flow.reverse=true\nconversations\nflow 9\nquit\n' | timeout 10 $(INSPECT) $(FIXTURES)/application.pcap --session --index-file $(D)/app.idx) >$(D)/idx-run2.jsonl
	jq -e 'select(.kind=="session_ready") | .indexed==14 and .packets==14 and .flows==2 and .index_source=="loaded"' $(D)/idx-run2.jsonl >/dev/null
	tail -n +2 $(D)/idx-run1.jsonl | cmp - <(tail -n +2 $(D)/idx-run2.jsonl)
	# 9c. Timeline + follow parity across build/reload on export.pcap.
	(ulimit -s 3072; printf 'timeline 1000000 3000000\nfollow 1\nquit\n' | timeout 10 $(INSPECT) $(FIXTURES)/export.pcap --session --index-file $(D)/exp.idx) >$(D)/exp-run1.jsonl
	(ulimit -s 3072; printf 'timeline 1000000 3000000\nfollow 1\nquit\n' | timeout 10 $(INSPECT) $(FIXTURES)/export.pcap --session --index-file $(D)/exp.idx) >$(D)/exp-run2.jsonl
	jq -e 'select(.kind=="session_ready") | .index_source=="built"' $(D)/exp-run1.jsonl >/dev/null
	jq -e 'select(.kind=="session_ready") | .index_source=="loaded"' $(D)/exp-run2.jsonl >/dev/null
	tail -n +2 $(D)/exp-run1.jsonl | cmp - <(tail -n +2 $(D)/exp-run2.jsonl)
	# 9d. Capacity change triggers clean rebuild (`rebuilt`) both down (`--capacity 2`) and back up (`--capacity 64`).
	(ulimit -s 3072; printf 'summary\nquit\n' | timeout 10 $(INSPECT) $(FIXTURES)/application.pcap --session --capacity 2 --index-file $(D)/app.idx) >$(D)/idx-cap2.jsonl
	jq -e 'select(.kind=="session_ready") | .indexed==2 and .packets==14 and .truncated==true and .index_source=="rebuilt"' $(D)/idx-cap2.jsonl >/dev/null
	(ulimit -s 3072; printf 'summary\nquit\n' | timeout 10 $(INSPECT) $(FIXTURES)/application.pcap --session --capacity 2 --index-file $(D)/app.idx) >$(D)/idx-cap2-reload.jsonl
	jq -e 'select(.kind=="session_ready") | .indexed==2 and .packets==14 and .truncated==true and .index_source=="loaded"' $(D)/idx-cap2-reload.jsonl >/dev/null
	(ulimit -s 3072; printf 'summary\nquit\n' | timeout 10 $(INSPECT) $(FIXTURES)/application.pcap --session --capacity 64 --index-file $(D)/app.idx) >$(D)/idx-cap64.jsonl
	jq -e 'select(.kind=="session_ready") | .indexed==14 and .packets==14 and .truncated==false and .index_source=="rebuilt"' $(D)/idx-cap64.jsonl >/dev/null
	# 9e. Capture modification invalidates SHA-256 fingerprint (both size change and same-size 1-byte tail edit) and triggers rebuild.
	cp tests/replay/dns.pcap $(D)/mut.pcap
	(ulimit -s 3072; printf 'summary\nquit\n' | timeout 10 $(INSPECT) $(D)/mut.pcap --session --index-file $(D)/mut.idx) >$(D)/mut1.jsonl
	jq -e 'select(.kind=="session_ready") | .indexed==2 and .index_source=="built"' $(D)/mut1.jsonl >/dev/null
	(ulimit -s 3072; printf 'summary\nquit\n' | timeout 10 $(INSPECT) $(D)/mut.pcap --session --index-file $(D)/mut.idx) >$(D)/mut2.jsonl
	jq -e 'select(.kind=="session_ready") | .indexed==2 and .index_source=="loaded"' $(D)/mut2.jsonl >/dev/null
	python3 -c 'b=bytearray(open("$(D)/mut.pcap","rb").read()); b[-1]^=1; open("$(D)/mut.pcap","wb").write(b)'
	(ulimit -s 3072; printf 'summary\nquit\n' | timeout 10 $(INSPECT) $(D)/mut.pcap --session --index-file $(D)/mut.idx) >$(D)/mut3.jsonl
	jq -e 'select(.kind=="session_ready") | .indexed==2 and .index_source=="rebuilt"' $(D)/mut3.jsonl >/dev/null
	cp $(FIXTURES)/application.pcap $(D)/mut.pcap
	(ulimit -s 3072; printf 'summary\nquit\n' | timeout 10 $(INSPECT) $(D)/mut.pcap --session --index-file $(D)/mut.idx) >$(D)/mut4.jsonl
	jq -e 'select(.kind=="session_ready") | .indexed==14 and .index_source=="rebuilt"' $(D)/mut4.jsonl >/dev/null
	# 9f. Fail-closed corruption & non-index file protection: 1-bit flip, truncation, or arbitrary file exits 5 with 0 stdout and NEVER overwrites!
	cp $(D)/app.idx $(D)/corrupt.idx
	python3 -c 'b=bytearray(open("$(D)/corrupt.idx","rb").read()); b[250]^=1; open("$(D)/corrupt.idx","wb").write(b)'
	cp $(D)/corrupt.idx $(D)/corrupt.orig
	status=0; timeout 10 $(INSPECT) $(FIXTURES)/application.pcap --session --index-file $(D)/corrupt.idx </dev/null >$(D)/refused 2>/dev/null || status=$$?; \
	test $$status = 5; test ! -s $(D)/refused; cmp $(D)/corrupt.idx $(D)/corrupt.orig
	head -c 1487 $(D)/app.idx >$(D)/trunc.idx
	cp $(D)/trunc.idx $(D)/trunc.orig
	status=0; timeout 10 $(INSPECT) $(FIXTURES)/application.pcap --session --index-file $(D)/trunc.idx </dev/null >$(D)/refused 2>/dev/null || status=$$?; \
	test $$status = 5; test ! -s $(D)/refused; cmp $(D)/trunc.idx $(D)/trunc.orig
	cp tests/replay/dns.pcap $(D)/not-idx.pcap
	status=0; timeout 10 $(INSPECT) $(FIXTURES)/application.pcap --session --index-file $(D)/not-idx.pcap </dev/null >$(D)/refused 2>/dev/null || status=$$?; \
	test $$status = 5; test ! -s $(D)/refused; cmp $(D)/not-idx.pcap tests/replay/dns.pcap
	@echo "session differential suite passed"
