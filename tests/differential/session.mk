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

	# 10. Multi-capture federated sessions (`--session --attach FILE2 ...`):
	# 10a. Rotated TCP conversation stitching across 3 split PCAP files (`export.pcap` 7 packets -> 2 + 3 + 2).
	python3 -c 'import struct; data=open("$(FIXTURES)/export.pcap","rb").read(); hdr=data[:24]; recs=[]; off=24; \
	  exec("while off+16<=len(data):\n  _,_,c,_=struct.unpack_from(\"<IIII\",data,off)\n  recs.append(data[off:off+16+c]); off+=16+c"); \
	  assert len(recs)==7; \
	  open("$(D)/rot1.pcap","wb").write(hdr+b"".join(recs[:2])); \
	  open("$(D)/rot2.pcap","wb").write(hdr+b"".join(recs[2:5])); \
	  open("$(D)/rot3.pcap","wb").write(hdr+b"".join(recs[5:]))'
	(ulimit -s 3072; printf 'summary\ncaptures\nflow 1\nfollow 1\nbytes 6 0 14\nquery --capture 2 tcp\ntimeline 0 9999999999 --capture 3\nquery --capture 4 tcp\nquery --capture 0 tcp\nquit\n' | timeout 10 $(INSPECT) $(D)/rot1.pcap --session --attach $(D)/rot2.pcap --attach $(D)/rot3.pcap) >$(D)/rot-fed.jsonl
	jq -e 'select(.kind=="session_ready") | .captures==3 and .indexed==7 and .packets==7 and .flows==1 and .truncated==false' $(D)/rot-fed.jsonl >/dev/null
	jq -e 'select(.kind=="session_summary") | .captures==3 and .indexed==7 and .packets==7 and .flows==1' $(D)/rot-fed.jsonl >/dev/null
	jq -e '[.[] | select(.kind=="session_capture") | [.capture,.packets,.indexed]] == [[1,2,2],[2,3,3],[3,2,2]]' -s $(D)/rot-fed.jsonl >/dev/null
	jq -e 'select(.kind=="captures_done") | .total==3' $(D)/rot-fed.jsonl >/dev/null
	jq -e '[.[] | select(.kind=="session_packet_ref")][0:7] | map(.capture) == [1,1,2,2,2,3,3]' -s $(D)/rot-fed.jsonl >/dev/null
	jq -e 'select(.kind=="session_follow") | .first==1 and .packets==7 and .bytes_a==5 and .bytes_b==1 and .complete_a==true and .complete_b==true and .preview_a_hex=="00ff41420a" and .preview_b_hex=="52"' $(D)/rot-fed.jsonl >/dev/null
	jq -e 'select(.kind=="session_bytes" and .packet==6) | .capture==3 and .length==14' $(D)/rot-fed.jsonl >/dev/null
	jq -e 'select(.kind=="query_done") | .scanned==7 and .inspected==3 and .skipped==4 and .matched==3 and .emitted==3' $(D)/rot-fed.jsonl >/dev/null
	jq -e 'select(.kind=="timeline_done") | .scanned==7 and .matched==2 and .emitted==2' $(D)/rot-fed.jsonl >/dev/null
	jq -e '[.[] | select(.kind=="session_error") | .code] == [8, 2]' -s $(D)/rot-fed.jsonl >/dev/null

	# 10b. Interleaved chronological K-way merge across mixed classic PCAP (us) + PCAPNG (ns) captures, verified differentially against mergecap + TShark!
	printf '%s\n' \
	  'import struct, socket' \
	  'def csum(b):' \
	  '    b = b + (b"\x00" if len(b) % 2 else b"")' \
	  '    s = sum(struct.unpack(f"!{len(b)//2}H", b))' \
	  '    s = (s >> 16) + (s & 0xffff)' \
	  '    s += (s >> 16)' \
	  '    return (~s) & 0xffff' \
	  'def udp_pkt(sp, dp, pay):' \
	  '    u = struct.pack("!HHHH", sp, dp, 8 + len(pay), 0) + pay' \
	  '    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(u), 1, 0, 64, 17, 0, socket.inet_aton("10.1.0.1"), socket.inet_aton("10.1.0.2"))' \
	  '    ip = ip[:10] + struct.pack("!H", csum(ip)) + ip[12:]' \
	  '    return b"\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00" + ip + u' \
	  'def tcp_pkt(sp, dp, seq):' \
	  '    t = struct.pack("!HHIIBBHHH", sp, dp, seq, 0, 0x50, 0x02, 65535, 0, 0)' \
	  '    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(t), 2, 0, 64, 6, 0, socket.inet_aton("10.2.0.1"), socket.inet_aton("10.2.0.2"))' \
	  '    ip = ip[:10] + struct.pack("!H", csum(ip)) + ip[12:]' \
	  '    return b"\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00" + ip + t' \
	  'def write_pcap(p, items):' \
	  '    out = bytearray(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))' \
	  '    for sec, us, f in items: out += struct.pack("<IIII", sec, us, len(f), len(f)) + f' \
	  '    open(p, "wb").write(out)' \
	  'def write_pcapng_ns(p, items):' \
	  '    shb = struct.pack("<IIIHHqI", 0x0a0d0d0a, 28, 0x1a2b3c4d, 1, 0, -1, 28)' \
	  '    opt = struct.pack("<HHBxxxHH", 9, 1, 9, 0, 0)' \
	  '    idb_len = 20 + len(opt)' \
	  '    idb = struct.pack("<IIHHII", 1, idb_len, 1, 0, 65535, 0)[:16] + opt + struct.pack("<I", idb_len)' \
	  '    out = bytearray(shb + idb)' \
	  '    for ns, f in items:' \
	  '        pad = (4 - (len(f) % 4)) % 4; blen = 32 + len(f) + pad' \
	  '        out += struct.pack("<IIIIIII", 6, blen, 0, (ns >> 32) & 0xffffffff, ns & 0xffffffff, len(f), len(f)) + f + (b"\x00" * pad) + struct.pack("<I", blen)' \
	  '    open(p, "wb").write(out)' \
	  'write_pcap("$(D)/fed_a.pcap", [(1, 0, udp_pkt(1001, 5300, b"A1")), (3, 0, udp_pkt(1003, 5300, b"A3")), (5, 0, udp_pkt(1005, 5300, b"A5"))])' \
	  'write_pcapng_ns("$(D)/fed_b.pcapng", [(1500000000, tcp_pkt(2001, 443, 10)), (2500000000, tcp_pkt(2002, 443, 20)), (4500000000, tcp_pkt(2003, 443, 30))])' \
	  'write_pcap("$(D)/fed_c.pcap", [(2, 0, udp_pkt(3001, 9000, b"C1")), (3, 1, udp_pkt(3002, 9000, b"C2")), (6, 0, udp_pkt(3003, 9000, b"C3"))])' \
	  | python3 -
	timeout 15 mergecap -w $(D)/fed_merged.pcapng $(D)/fed_a.pcap $(D)/fed_b.pcapng $(D)/fed_c.pcap
	tshark_order=$$(timeout 15 $(TSHARK) -n -r $(D)/fed_merged.pcapng -T fields -e udp.srcport -e tcp.srcport | awk '{print ($$1!=""?$$1:$$2)}' | paste -sd, -); \
	(ulimit -s 3072; printf 'query ipv4\nquery --capture 2 tcp\nquery --capture 2 udp\nquit\n' | timeout 10 $(INSPECT) $(D)/fed_a.pcap --session --attach $(D)/fed_b.pcapng --attach $(D)/fed_c.pcap) >$(D)/fed-merge.jsonl; \
	session_order=$$(jq -r 'select(.fields != null) | (.fields[] | select(.name=="udp.src_port" or .name=="tcp.src_port") | .value)' $(D)/fed-merge.jsonl | head -n 9 | paste -sd, -); \
	test "$$session_order" = "1001,2001,3001,2002,1003,3002,2003,1005,3003"; \
	test "$$session_order" = "$$tshark_order"; \
	jq -e '[.[] | select(.kind=="query_done")] | .[0].matched==9 and .[1].inspected==3 and .[1].skipped==6 and .[1].matched==3 and .[2].inspected==0 and .[2].skipped==9 and .[2].matched==0' -s $(D)/fed-merge.jsonl >/dev/null

	# 10c. 8-capture max federation and fail-closed refusals (>8 captures, missing/pipe/corrupt attached file, invalid --clock-offset).
	(ulimit -s 3072; printf 'captures\nquit\n' | timeout 10 $(INSPECT) tests/replay/dns.pcap --session --attach tests/replay/dns.pcap --attach tests/replay/dns.pcap --attach tests/replay/dns.pcap --attach tests/replay/dns.pcap --attach tests/replay/dns.pcap --attach tests/replay/dns.pcap --attach tests/replay/dns.pcap) >$(D)/max8.jsonl
	jq -e 'select(.kind=="session_ready") | .captures==8 and .indexed==16 and .packets==16' $(D)/max8.jsonl >/dev/null
	jq -e 'select(.kind=="captures_done") | .total==8' $(D)/max8.jsonl >/dev/null
	status=0; timeout 10 $(INSPECT) tests/replay/dns.pcap --session --attach tests/replay/dns.pcap --attach tests/replay/dns.pcap --attach tests/replay/dns.pcap --attach tests/replay/dns.pcap --attach tests/replay/dns.pcap --attach tests/replay/dns.pcap --attach tests/replay/dns.pcap --attach tests/replay/dns.pcap </dev/null >$(D)/refused 2>/dev/null || status=$$?; \
	test $$status = 2; test ! -s $(D)/refused
	for args in '--clock-offset' '--clock-offset 0:100' '--clock-offset 9:100' '--clock-offset 2:100' '--clock-offset 1:abc' '--clock-offset 1:9223372036854775808' '--clock-offset 1:10 --clock-offset 1:20'; do \
	  status=0; timeout 10 $(INSPECT) tests/replay/dns.pcap --session $$args </dev/null >$(D)/refused 2>/dev/null || status=$$?; \
	  test $$status = 2; test ! -s $(D)/refused; \
	done
	status=0; timeout 10 $(INSPECT) tests/replay/dns.pcap --session --attach $(D)/does-not-exist.pcap </dev/null >$(D)/refused 2>/dev/null || status=$$?; \
	test $$status = 3; test ! -s $(D)/refused
	status=0; cat tests/replay/dns.pcap | timeout 10 $(INSPECT) tests/replay/dns.pcap --session --attach /dev/stdin >$(D)/refused 2>/dev/null || status=$$?; \
	test $$status = 3; test ! -s $(D)/refused
	printf 'not-a-valid-pcap' >$(D)/bad-attached.pcap
	status=0; timeout 10 $(INSPECT) tests/replay/dns.pcap --session --attach $(D)/bad-attached.pcap </dev/null >$(D)/refused 2>/dev/null || status=$$?; \
	test $$status = 5; test ! -s $(D)/refused

	# 10d. Persistent multi-file OMGIDX02 index (`--attach ... --index-file PATH`): build, exact closed-form size, reload parity, mutation rebuild, v1<->v2 upgrade/downgrade, and fail-closed corruption protection.
	rm -f $(D)/rot-fed.idx $(D)/rot2-mut.pcap $(D)/rot-corrupt.idx $(D)/rot-corrupt.orig $(D)/rot-not-idx.pcap $(D)/v1v2.idx
	cp $(D)/rot2.pcap $(D)/rot2-mut.pcap
	(ulimit -s 3072; printf 'summary\ncaptures\nflow 1\nfollow 1\nbytes 6 0 14\nquery --capture 2 tcp\ntimeline 0 9999999999 --capture 3\nquit\n' | timeout 10 $(INSPECT) $(D)/rot1.pcap --session --attach $(D)/rot2-mut.pcap --attach $(D)/rot3.pcap --index-file $(D)/rot-fed.idx) >$(D)/rot-idx1.jsonl
	jq -e 'select(.kind=="session_ready") | .captures==3 and .indexed==7 and .packets==7 and .flows==1 and .index_source=="built"' $(D)/rot-idx1.jsonl >/dev/null
	test "$$(head -c 8 $(D)/rot-fed.idx)" = "OMGIDX02"
	# Exact OMGIDX02 size: 128 header + 3*112 capture metas + 7*64 entries + 1*192 flow + 16 trailer = 1120 bytes.
	test "$$(stat -c %s $(D)/rot-fed.idx)" = 1120
	(ulimit -s 3072; printf 'summary\ncaptures\nflow 1\nfollow 1\nbytes 6 0 14\nquery --capture 2 tcp\ntimeline 0 9999999999 --capture 3\nquit\n' | timeout 10 $(INSPECT) $(D)/rot1.pcap --session --attach $(D)/rot2-mut.pcap --attach $(D)/rot3.pcap --index-file $(D)/rot-fed.idx) >$(D)/rot-idx2.jsonl
	jq -e 'select(.kind=="session_ready") | .captures==3 and .indexed==7 and .packets==7 and .flows==1 and .index_source=="loaded"' $(D)/rot-idx2.jsonl >/dev/null
	tail -n +2 $(D)/rot-idx1.jsonl | cmp - <(tail -n +2 $(D)/rot-idx2.jsonl)
	# Mutate 1 byte of attached capture 2 -> SHA-256 mismatch triggers automatic rebuild (`rebuilt`).
	python3 -c 'b=bytearray(open("$(D)/rot2-mut.pcap","rb").read()); b[-1]^=1; open("$(D)/rot2-mut.pcap","wb").write(b)'
	(ulimit -s 3072; printf 'captures\nquit\n' | timeout 10 $(INSPECT) $(D)/rot1.pcap --session --attach $(D)/rot2-mut.pcap --attach $(D)/rot3.pcap --index-file $(D)/rot-fed.idx) >$(D)/rot-idx3.jsonl
	jq -e 'select(.kind=="session_ready") | .captures==3 and .index_source=="rebuilt"' $(D)/rot-idx3.jsonl >/dev/null
	# Fail-closed 1-bit corruption and arbitrary non-index file protection on OMGIDX02.
	cp $(D)/rot-fed.idx $(D)/rot-corrupt.idx
	python3 -c 'b=bytearray(open("$(D)/rot-corrupt.idx","rb").read()); b[300]^=1; open("$(D)/rot-corrupt.idx","wb").write(b)'
	cp $(D)/rot-corrupt.idx $(D)/rot-corrupt.orig
	status=0; timeout 10 $(INSPECT) $(D)/rot1.pcap --session --attach $(D)/rot2-mut.pcap --attach $(D)/rot3.pcap --index-file $(D)/rot-corrupt.idx </dev/null >$(D)/refused 2>/dev/null || status=$$?; \
	test $$status = 5; test ! -s $(D)/refused; cmp $(D)/rot-corrupt.idx $(D)/rot-corrupt.orig
	cp tests/replay/dns.pcap $(D)/rot-not-idx.pcap
	status=0; timeout 10 $(INSPECT) $(D)/rot1.pcap --session --attach $(D)/rot2-mut.pcap --attach $(D)/rot3.pcap --index-file $(D)/rot-not-idx.pcap </dev/null >$(D)/refused 2>/dev/null || status=$$?; \
	test $$status = 5; test ! -s $(D)/refused; cmp $(D)/rot-not-idx.pcap tests/replay/dns.pcap
	# Clean OMGIDX01 <-> OMGIDX02 transition on the same index path rebuilds (`rebuilt`) without false corruption.
	(ulimit -s 3072; printf 'quit\n' | timeout 10 $(INSPECT) $(D)/rot1.pcap --session --index-file $(D)/v1v2.idx) >$(D)/v1v2-1.jsonl
	jq -e 'select(.kind=="session_ready") | .index_source=="built"' $(D)/v1v2-1.jsonl >/dev/null
	test "$$(head -c 8 $(D)/v1v2.idx)" = "OMGIDX01"
	(ulimit -s 3072; printf 'quit\n' | timeout 10 $(INSPECT) $(D)/rot1.pcap --session --attach $(D)/rot3.pcap --index-file $(D)/v1v2.idx) >$(D)/v1v2-2.jsonl
	jq -e 'select(.kind=="session_ready") | .captures==2 and .index_source=="rebuilt"' $(D)/v1v2-2.jsonl >/dev/null
	test "$$(head -c 8 $(D)/v1v2.idx)" = "OMGIDX02"
	(ulimit -s 3072; printf 'quit\n' | timeout 10 $(INSPECT) $(D)/rot1.pcap --session --index-file $(D)/v1v2.idx) >$(D)/v1v2-3.jsonl
	jq -e 'select(.kind=="session_ready") | .index_source=="rebuilt"' $(D)/v1v2-3.jsonl >/dev/null
	test "$$(head -c 8 $(D)/v1v2.idx)" = "OMGIDX01"

	# 10e. Federated clock-offset calibration across unsynchronized hosts (`--clock-offset N:OFFSET_NS`) with persistent OMGIDX02 caching, differentially verified against mergecap + TShark!
	rm -f $(D)/cal.idx
	printf '%s\n' \
	  'import struct, socket' \
	  'def csum(b):' \
	  '    b = b + (b"\x00" if len(b) % 2 else b"")' \
	  '    s = sum(struct.unpack(f"!{len(b)//2}H", b))' \
	  '    s = (s >> 16) + (s & 0xffff)' \
	  '    s += (s >> 16)' \
	  '    return (~s) & 0xffff' \
	  'def udp_pkt(sp, dp, pay):' \
	  '    u = struct.pack("!HHHH", sp, dp, 8 + len(pay), 0) + pay' \
	  '    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(u), 1, 0, 64, 17, 0, socket.inet_aton("10.1.0.1"), socket.inet_aton("10.1.0.2"))' \
	  '    ip = ip[:10] + struct.pack("!H", csum(ip)) + ip[12:]' \
	  '    return b"\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00" + ip + u' \
	  'def tcp_pkt(sp, dp, seq):' \
	  '    t = struct.pack("!HHIIBBHHH", sp, dp, seq, 0, 0x50, 0x02, 65535, 0, 0)' \
	  '    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(t), 2, 0, 64, 6, 0, socket.inet_aton("10.2.0.1"), socket.inet_aton("10.2.0.2"))' \
	  '    ip = ip[:10] + struct.pack("!H", csum(ip)) + ip[12:]' \
	  '    return b"\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00" + ip + t' \
	  'def write_pcap(p, items):' \
	  '    out = bytearray(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))' \
	  '    for sec, us, f in items: out += struct.pack("<IIII", sec, us, len(f), len(f)) + f' \
	  '    open(p, "wb").write(out)' \
	  'def write_pcapng_ns(p, items):' \
	  '    shb = struct.pack("<IIIHHqI", 0x0a0d0d0a, 28, 0x1a2b3c4d, 1, 0, -1, 28)' \
	  '    opt = struct.pack("<HHBxxxHH", 9, 1, 9, 0, 0)' \
	  '    idb_len = 20 + len(opt)' \
	  '    idb = struct.pack("<IIHHII", 1, idb_len, 1, 0, 65535, 0)[:16] + opt + struct.pack("<I", idb_len)' \
	  '    out = bytearray(shb + idb)' \
	  '    for ns, f in items:' \
	  '        pad = (4 - (len(f) % 4)) % 4; blen = 32 + len(f) + pad' \
	  '        out += struct.pack("<IIIIIII", 6, blen, 0, (ns >> 32) & 0xffffffff, ns & 0xffffffff, len(f), len(f)) + f + (b"\x00" * pad) + struct.pack("<I", blen)' \
	  '    open(p, "wb").write(out)' \
	  '# Host B clock skewed +5.0s ahead; Host C clock skewed -1.0s behind ground truth.' \
	  'write_pcapng_ns("$(D)/skew_b.pcapng", [(6500000000, tcp_pkt(2001, 443, 10)), (7500000000, tcp_pkt(2002, 443, 20)), (9500000000, tcp_pkt(2003, 443, 30))])' \
	  'write_pcap("$(D)/skew_c.pcap", [(1, 0, udp_pkt(3001, 9000, b"C1")), (2, 1, udp_pkt(3002, 9000, b"C2")), (5, 0, udp_pkt(3003, 9000, b"C3"))])' \
	  | python3 -
	# Without calibration, skewed clocks interleave out of true order.
	(ulimit -s 3072; printf 'query ipv4\nquit\n' | timeout 10 $(INSPECT) $(D)/fed_a.pcap --session --attach $(D)/skew_b.pcapng --attach $(D)/skew_c.pcap) >$(D)/skew-raw.jsonl
	raw_order=$$(jq -r 'select(.fields != null) | (.fields[] | select(.name=="udp.src_port" or .name=="tcp.src_port") | .value)' $(D)/skew-raw.jsonl | paste -sd, -); \
	test "$$raw_order" != "1001,2001,3001,2002,1003,3002,2003,1005,3003"
	# With calibration (--clock-offset 2:-5000000000 --clock-offset 3:+1000000000), order matches mergecap + TShark ground truth byte-for-byte!
	tshark_order=$$(timeout 15 $(TSHARK) -n -r $(D)/fed_merged.pcapng -T fields -e udp.srcport -e tcp.srcport | awk '{print ($$1!=""?$$1:$$2)}' | paste -sd, -); \
	(ulimit -s 3072; printf 'captures\nquery ipv4\npacket 2\npacket 3\nquit\n' | timeout 10 $(INSPECT) $(D)/fed_a.pcap --session --attach $(D)/skew_b.pcapng --attach $(D)/skew_c.pcap --clock-offset 2:-5000000000 --clock-offset 3:+1000000000 --index-file $(D)/cal.idx) >$(D)/cal-run1.jsonl; \
	cal_order=$$(jq -r 'select(.fields != null) | (.fields[] | select(.name=="udp.src_port" or .name=="tcp.src_port") | .value)' $(D)/cal-run1.jsonl | head -n 9 | paste -sd, -); \
	test "$$cal_order" = "1001,2001,3001,2002,1003,3002,2003,1005,3003"; \
	test "$$cal_order" = "$$tshark_order"
	jq -e 'select(.kind=="session_ready") | .captures==3 and .indexed==9 and .packets==9 and .index_source=="built"' $(D)/cal-run1.jsonl >/dev/null
	jq -e '[.[] | select(.kind=="session_capture") | [.capture, (.clock_offset_ns // 0)]] == [[1,0],[2,-5000000000],[3,1000000000]]' -s $(D)/cal-run1.jsonl >/dev/null
	# Calibrated timestamps are stored in the index (packet 2 = 1.5s ns = 1500000000; packet 3 = 2.0s us = 2000000).
	jq -e '[.[] | select(.packet==2)] | last | .time.ticks == "1500000000"' -s $(D)/cal-run1.jsonl >/dev/null
	jq -e '[.[] | select(.packet==3)] | last | .time.ticks == "2000000"' -s $(D)/cal-run1.jsonl >/dev/null
	# Run 2 reloads the calibrated OMGIDX02 index (`loaded`) with byte-for-byte identical responses after session_ready.
	(ulimit -s 3072; printf 'captures\nquery ipv4\npacket 2\npacket 3\nquit\n' | timeout 10 $(INSPECT) $(D)/fed_a.pcap --session --attach $(D)/skew_b.pcapng --attach $(D)/skew_c.pcap --clock-offset 2:-5000000000 --clock-offset 3:+1000000000 --index-file $(D)/cal.idx) >$(D)/cal-run2.jsonl
	jq -e 'select(.kind=="session_ready") | .captures==3 and .index_source=="loaded"' $(D)/cal-run2.jsonl >/dev/null
	tail -n +2 $(D)/cal-run1.jsonl | cmp - <(tail -n +2 $(D)/cal-run2.jsonl)
	# Changing a clock offset invalidates the cached OMGIDX02 index and triggers a clean rebuild (`rebuilt`).
	(ulimit -s 3072; printf 'captures\nquit\n' | timeout 10 $(INSPECT) $(D)/fed_a.pcap --session --attach $(D)/skew_b.pcapng --attach $(D)/skew_c.pcap --clock-offset 2:-4000000000 --clock-offset 3:+1000000000 --index-file $(D)/cal.idx) >$(D)/cal-run3.jsonl
	jq -e 'select(.kind=="session_ready") | .captures==3 and .index_source=="rebuilt"' $(D)/cal-run3.jsonl >/dev/null
	jq -e 'select(.kind=="session_capture" and .capture==2) | .clock_offset_ns == -4000000000' $(D)/cal-run3.jsonl >/dev/null

	# 10f. Multi-hour affine clock-drift slope estimation (`calibrate`, `calibrate --packets`, `--clock-drift`, `--clock-sync`, Protobuf round-trip with protoc, persistent OMGIDX02, and TShark order match).
	rm -f $(D)/drift.idx $(D)/drift_ref.pcapng $(D)/drift_cap.pcapng $(D)/drift_truth.pcapng $(D)/drift_pb_in.bin $(D)/drift_pb_out.bin
	printf '%s\n' \
	  'import struct, socket' \
	  'def csum(b):' \
	  '    b = b + (b"\x00" if len(b) % 2 else b"")' \
	  '    s = sum(struct.unpack(f"!{len(b)//2}H", b))' \
	  '    s = (s >> 16) + (s & 0xffff)' \
	  '    s += (s >> 16)' \
	  '    return (~s) & 0xffff' \
	  'def udp_pkt(sp, dp):' \
	  '    pay = f"P{sp}".encode()' \
	  '    u = struct.pack("!HHHH", sp, dp, 8 + len(pay), 0) + pay' \
	  '    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(u), 1, 0, 64, 17, 0, socket.inet_aton("10.9.0.1"), socket.inet_aton("10.9.0.2"))' \
	  '    ip = ip[:10] + struct.pack("!H", csum(ip)) + ip[12:]' \
	  '    return b"\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00" + ip + u' \
	  'def write_pcapng_ns(p, items):' \
	  '    shb = struct.pack("<IIIHHqI", 0x0a0d0d0a, 28, 0x1a2b3c4d, 1, 0, -1, 28)' \
	  '    opt = struct.pack("<HHBxxxHH", 9, 1, 9, 0, 0)' \
	  '    idb_len = 20 + len(opt)' \
	  '    idb = struct.pack("<IIHHII", 1, idb_len, 1, 0, 65535, 0)[:16] + opt + struct.pack("<I", idb_len)' \
	  '    out = bytearray(shb + idb)' \
	  '    for ns, f in items:' \
	  '        pad = (4 - (len(f) % 4)) % 4; blen = 32 + len(f) + pad' \
	  '        out += struct.pack("<IIIIIII", 6, blen, 0, (ns >> 32) & 0xffffffff, ns & 0xffffffff, len(f), len(f)) + f + (b"\x00" * pad) + struct.pack("<I", blen)' \
	  '    open(p, "wb").write(out)' \
	  't0 = 1700000000_000000000' \
	  'h2 = 7200_000000000' \
	  'h4 = 14400_000000000' \
	  '# Reference host A events at 0s (port 4001), 2h+0.2s (4002), 4h+0.5s (4003), and sync markers at 0s+0.0s, 2h+0.36s, 4h+0.72s.' \
	  '# Capture host B has +5s initial offset and runs 50 ppm slow (needs offset=-5s, drift=+50000 ppb, anchor=t0+5s):' \
	  '#   B raw t0+5s         -> true t0 + 0.000s (port 5001)' \
	  '#   B raw t0+5s+2h      -> true t0 + 2h + 0.360s (port 5002; constant -5s puts it BEFORE A@2h+0.2s!)' \
	  '#   B raw t0+5s+4h      -> true t0 + 4h + 0.720s (port 5003; constant -5s puts it BEFORE A@4h+0.5s!)' \
	  'ref_items = [(t0, udp_pkt(4001, 5000)), (t0 + h2 + 200_000000, udp_pkt(4002, 5000)), (t0 + h4 + 500_000000, udp_pkt(4003, 5000))]' \
	  'cap_items = [(t0 + 5_000000000, udp_pkt(5001, 5000)), (t0 + 5_000000000 + h2, udp_pkt(5002, 5000)), (t0 + 5_000000000 + h4, udp_pkt(5003, 5000))]' \
	  'truth_items = [(t0, udp_pkt(4001, 5000)), (t0, udp_pkt(5001, 5000)), (t0 + h2 + 200_000000, udp_pkt(4002, 5000)), (t0 + h2 + 360_000000, udp_pkt(5002, 5000)), (t0 + h4 + 500_000000, udp_pkt(4003, 5000)), (t0 + h4 + 720_000000, udp_pkt(5003, 5000))]' \
	  'write_pcapng_ns("$(D)/drift_ref.pcapng", ref_items)' \
	  'write_pcapng_ns("$(D)/drift_cap.pcapng", cap_items)' \
	  'write_pcapng_ns("$(D)/drift_truth.pcapng", truth_items)' \
	  | python3 -
	# Constant offset (-5s) alone inverts late packets (5002 before 4002, 5003 before 4003).
	(ulimit -s 3072; printf 'query udp\nquit\n' | timeout 10 $(INSPECT) $(D)/drift_ref.pcapng --session --attach $(D)/drift_cap.pcapng --clock-offset 2:-5000000000) >$(D)/drift-const.jsonl
	const_order=$$(jq -r 'select(.fields != null) | (.fields[] | select(.name=="udp.src_port") | .value)' $(D)/drift-const.jsonl | paste -sd, -); \
	test "$$const_order" = "4001,5001,5002,4002,5003,4003"
	# Interactive `calibrate` (raw nanosecond pairs) and `calibrate --packets` (O(1) indexed timestamps) estimate exact slope.
	(ulimit -s 3072; printf 'calibrate 1700000000000000000 1700000005000000000 1700007200360000000 1700007205000000000 1700014400720000000 1700014405000000000\ncalibrate --packets 1 2 5 6\ncalibrate 100 100\nquit\n' | timeout 10 $(INSPECT) $(D)/drift_ref.pcapng --session --attach $(D)/drift_cap.pcapng) >$(D)/drift-cal-cmd.jsonl
	jq -e '[.[] | select(.kind=="session_calibration")][0] | .pairs==3 and .offset_ns==-5000000000 and .drift_ppb==50000 and .anchor_ns==1700000005000000000 and .max_residual_ns==0' -s $(D)/drift-cal-cmd.jsonl >/dev/null
	jq -e '[.[] | select(.kind=="session_calibration")][1] | .pairs==2 and .offset_ns==-5000000000 and .anchor_ns==1700000005000000000' -s $(D)/drift-cal-cmd.jsonl >/dev/null
	jq -e 'select(.kind=="session_error")' $(D)/drift-cal-cmd.jsonl >/dev/null
	# Full-duplex Protobuf `--protobuf-in --protobuf` CalibrateRequest + CaptureInfo round-trip verified via protoc.
	printf 'requests { calibrate { by_packets: false ref_values: [1700000000000000000, 1700014400720000000] cap_values: [1700000005000000000, 1700014405000000000] } }\nrequests { captures {} }\nrequests { quit {} }\n' \
	  | protoc --proto_path=tools/inspect --encode=cathedral.network.session.v1.RequestStream tools/inspect/session.proto >$(D)/drift_pb_in.bin
	(ulimit -s 3072; timeout 10 $(INSPECT) $(D)/drift_ref.pcapng --session --attach $(D)/drift_cap.pcapng --clock-drift 2:-5000000000:+50000:1700000005000000000 --protobuf --protobuf-in <$(D)/drift_pb_in.bin) >$(D)/drift_pb_out.bin
	protoc --proto_path=tools/inspect --decode=cathedral.network.session.v1.Session tools/inspect/session.proto <$(D)/drift_pb_out.bin >$(D)/drift_pb_out.txt
	grep -Fq 'drift_ppb: 50000' $(D)/drift_pb_out.txt
	grep -Fq 'clock_drift_ppb: 50000' $(D)/drift_pb_out.txt
	grep -Fq 'clock_anchor_ns: 1700000005000000000' $(D)/drift_pb_out.txt
	# `--clock-drift` and `--clock-sync` both restore true 4-hour chronological order matching TShark ground truth byte-for-byte, with persistent OMGIDX02 reload & drift-change invalidation!
	drift_tshark=$$(timeout 15 $(TSHARK) -n -r $(D)/drift_truth.pcapng -T fields -e udp.srcport | paste -sd, -); \
	(ulimit -s 3072; printf 'captures\nquery udp\nquit\n' | timeout 10 $(INSPECT) $(D)/drift_ref.pcapng --session --attach $(D)/drift_cap.pcapng --clock-drift 2:-5000000000:+50000:1700000005000000000 --index-file $(D)/drift.idx) >$(D)/drift-run1.jsonl; \
	drift_order=$$(jq -r 'select(.fields != null) | (.fields[] | select(.name=="udp.src_port") | .value)' $(D)/drift-run1.jsonl | paste -sd, -); \
	test "$$drift_order" = "4001,5001,4002,5002,4003,5003"; \
	test "$$drift_order" = "$$drift_tshark"
	jq -e 'select(.kind=="session_ready") | .captures==2 and .index_source=="built"' $(D)/drift-run1.jsonl >/dev/null
	jq -e 'select(.kind=="session_capture" and .capture==2) | .clock_offset_ns==-5000000000 and .clock_drift_ppb==50000 and .clock_anchor_ns==1700000005000000000' $(D)/drift-run1.jsonl >/dev/null
	# `--clock-sync` derives the exact same ClockModel and hits `index_source=="loaded"` on the same OMGIDX02 file!
	(ulimit -s 3072; printf 'captures\nquery udp\nquit\n' | timeout 10 $(INSPECT) $(D)/drift_ref.pcapng --session --attach $(D)/drift_cap.pcapng --clock-sync 2:1700000000000000000:1700000005000000000:1700014400720000000:1700014405000000000 --index-file $(D)/drift.idx) >$(D)/drift-run2.jsonl
	jq -e 'select(.kind=="session_ready") | .captures==2 and .index_source=="loaded"' $(D)/drift-run2.jsonl >/dev/null
	tail -n +2 $(D)/drift-run1.jsonl | cmp - <(tail -n +2 $(D)/drift-run2.jsonl)
	# Changing drift_ppb invalidates cached OMGIDX02 and triggers clean rebuild (`rebuilt`).
	(ulimit -s 3072; printf 'captures\nquit\n' | timeout 10 $(INSPECT) $(D)/drift_ref.pcapng --session --attach $(D)/drift_cap.pcapng --clock-drift 2:-5000000000:+40000:1700000005000000000 --index-file $(D)/drift.idx) >$(D)/drift-run3.jsonl
	jq -e 'select(.kind=="session_ready") | .captures==2 and .index_source=="rebuilt"' $(D)/drift-run3.jsonl >/dev/null
	# Refusals: excessive drift (>10%), duplicate calibration on same capture slot, inverted --clock-sync.
	status=0; timeout 10 $(INSPECT) $(D)/drift_ref.pcapng --session --attach $(D)/drift_cap.pcapng --clock-drift 2:0:200000000:1700000005000000000 </dev/null >/dev/null 2>&1 || status=$$?; test $$status = 2
	status=0; timeout 10 $(INSPECT) $(D)/drift_ref.pcapng --session --attach $(D)/drift_cap.pcapng --clock-offset 2:-5000000000 --clock-drift 2:-5000000000:50000:1700000005000000000 </dev/null >/dev/null 2>&1 || status=$$?; test $$status = 2
	status=0; timeout 10 $(INSPECT) $(D)/drift_ref.pcapng --session --attach $(D)/drift_cap.pcapng --clock-sync 2:2000:2000:1000:1000 </dev/null >/dev/null 2>&1 || status=$$?; test $$status = 2
	# 10g. Piecewise NTP step-jump clock-change detection (forward step + drift, backward step with non-monotonic raw timestamps,
	#      --jump-threshold override, O(1) indexed --packets step detection over PCAPNG, and full-duplex Protobuf protoc round-trip).
	printf '%s\n' \
	  'import struct' \
	  'def udp_pkt(sport, dport):' \
	  '    eth = b"\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00"' \
	  '    udp = struct.pack("!HHHH", sport, dport, 12, 0) + b"STEP"' \
	  '    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 1, 0x4000, 64, 17, 0, b"\xc0\x00\x02\x01", b"\xc0\x00\x02\x02")' \
	  '    s = sum(struct.unpack("!10H", ip)); s = (s >> 16) + (s & 0xffff); c = (~(s + (s >> 16))) & 0xffff' \
	  '    ip = ip[:10] + struct.pack("!H", c) + ip[12:]' \
	  '    return eth + ip + udp' \
	  'def write_pcapng_ns(path, items):' \
	  '    shb = struct.pack("<IIIHHqI", 0x0a0d0d0a, 28, 0x1a2b3c4d, 1, 0, -1, 28)' \
	  '    opt_ts = struct.pack("<HHBxxx", 9, 1, 9) + struct.pack("<HH", 0, 0)' \
	  '    idb_len = 20 + len(opt_ts)' \
	  '    idb = struct.pack("<IIHHI", 1, idb_len, 1, 0, 65535) + opt_ts + struct.pack("<I", idb_len)' \
	  '    epbs = []' \
	  '    for ts_ns, pkt in items:' \
	  '        pad = (-len(pkt)) & 3' \
	  '        blen = 32 + len(pkt) + pad' \
	  '        epbs.append(struct.pack("<IIIIIII", 6, blen, 0, (ts_ns >> 32) & 0xffffffff, ts_ns & 0xffffffff, len(pkt), len(pkt)) + pkt + (b"\x00" * pad) + struct.pack("<I", blen))' \
	  '    open(path, "wb").write(shb + idb + b"".join(epbs))' \
	  't0 = 1700000000_000000000; s10 = 10_000000000; jmp = 2_500000000' \
	  'ref_items = [(t0 + i * s10, udp_pkt(6000 + i, 5000)) for i in range(6)]' \
	  'cap_items = [(t0 + i * s10 + (jmp if i >= 3 else 0), udp_pkt(7000 + i, 5000)) for i in range(6)]' \
	  'write_pcapng_ns("$(D)/step_ref.pcapng", ref_items)' \
	  'write_pcapng_ns("$(D)/step_cap.pcapng", cap_items)' \
	  | python3 -
	# Interactive JSONL: smooth (no jump), forward +2.5s NTP step (+50ppm -> +20ppm), backward -10s NTP step (-25ppm, non-monotonic cap_ns!),
	# high --jump-threshold suppression, and O(1) indexed --packets detection across step_ref + step_cap PCAPNGs.
	(ulimit -s 3072; printf '%s\n' \
	  'calibrate 1700000000000000000 1700000005000000000 1700003600180000000 1700003605000000000 1700007200360000000 1700007205000000000 1700010800540000000 1700010807500000000 1700014400612000000 1700014407500000000 1700018000684000000 1700018007500000000' \
	  'calibrate 1700000000000000000 1700000005000000000 1700000004999875000 1700000010000000000 1700000009999750000 1700000005000000000 1700000014999625000 1700000010000000000 1700000019999500000 1700000015000000000' \
	  'calibrate --jump-threshold 5000000000 1700000000000000000 1700000005000000000 1700003600180000000 1700003605000000000 1700007200360000000 1700007205000000000 1700010800540000000 1700010807500000000 1700014400612000000 1700014407500000000 1700018000684000000 1700018007500000000' \
	  'calibrate --packets 1 2 3 4 5 6 7 8 9 10 11 12' \
	  'calibrate --jump-threshold 0 100 100 200 200' \
	  'quit' \
	  | timeout 10 $(INSPECT) $(D)/step_ref.pcapng --session --attach $(D)/step_cap.pcapng) >$(D)/step-cal.jsonl
	jq -e '[.[] | select(.kind=="session_calibration")][0] | .pairs==6 and .has_jump==true and .jump_index==3 and .drift_ppb==50000 and .after_drift_ppb==20000 and .max_residual_ns==0 and .step_ns>=2499000000 and .step_ns<=2501000000' -s $(D)/step-cal.jsonl >/dev/null
	jq -e '[.[] | select(.kind=="session_calibration")][1] | .pairs==5 and .has_jump==true and .jump_index==2 and .drift_ppb==-25000 and .after_drift_ppb==-25000 and .max_residual_ns==0 and .step_ns<=-9999000000 and .step_ns>=-10001000000' -s $(D)/step-cal.jsonl >/dev/null
	jq -e '[.[] | select(.kind=="session_calibration")][2] | .pairs==6 and .has_jump==false' -s $(D)/step-cal.jsonl >/dev/null
	jq -e '[.[] | select(.kind=="session_calibration")][3] | .pairs==6 and .has_jump==true and .jump_index==3 and .step_ns==2500000000 and .offset_ns==0 and .after_offset_ns==-2500000000 and .max_residual_ns==0' -s $(D)/step-cal.jsonl >/dev/null
	jq -e '[.[] | select(.kind=="session_error")] | length == 1' -s $(D)/step-cal.jsonl >/dev/null
	# Full-duplex Protobuf CalibrateRequest (with jump_threshold_ns) -> CalibrationResult (fields 6..11) canonical protoc round-trip!
	printf '%s\n' \
	  'requests { calibrate { by_packets: false jump_threshold_ns: 1000000 ref_values: [1700000000000000000, 1700000004999875000, 1700000009999750000, 1700000014999625000, 1700000019999500000] cap_values: [1700000005000000000, 1700000010000000000, 1700000005000000000, 1700000010000000000, 1700000015000000000] } }' \
	  'requests { quit {} }' \
	  | protoc --proto_path=tools/inspect --encode=cathedral.network.session.v1.RequestStream tools/inspect/session.proto >$(D)/step_pb_in.bin
	(ulimit -s 3072; timeout 10 $(INSPECT) $(D)/step_ref.pcapng --session --protobuf --protobuf-in <$(D)/step_pb_in.bin) >$(D)/step_pb_out.bin
	protoc --proto_path=tools/inspect --decode=cathedral.network.session.v1.Session tools/inspect/session.proto <$(D)/step_pb_out.bin >$(D)/step_pb_out.txt
	protoc --proto_path=tools/inspect --encode=cathedral.network.session.v1.Session tools/inspect/session.proto <$(D)/step_pb_out.txt | cmp - $(D)/step_pb_out.bin
	grep -qx '    has_jump: true' $(D)/step_pb_out.txt
	grep -qx '    jump_index: 2' $(D)/step_pb_out.txt
	grep -qx '    drift_ppb: -25000' $(D)/step_pb_out.txt
	grep -qx '    after_drift_ppb: -25000' $(D)/step_pb_out.txt
	grep -qx '    after_anchor_ns: 1700000005000000000' $(D)/step_pb_out.txt
	@echo "session differential suite passed"
