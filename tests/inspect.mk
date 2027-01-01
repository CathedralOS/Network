# Offline CLI contracts. Run make inspect at the repository root.
inspect:
	$(RUN) --build-dir build/inspect tools/inspect/build.omg </dev/null
	timeout 10 build/inspect/inspect --fields </dev/null >build/fields.jsonl
	# Reject flag typos before even opening the capture.
	timeout 10 build/inspect/inspect build/no-file.pcap --conversatons </dev/null >build/bad-option.stdout 2>build/bad-option.stderr ; test $$? = 2
	test ! -s build/bad-option.stdout
	grep -q '^usage: inspect' build/bad-option.stderr
	grep -Fq '"name":"dns.answer.ttl"' build/fields.jsonl
	timeout 10 build/inspect/inspect --filters </dev/null >build/filters.jsonl
	grep -Fq '"name":"tcp","type":"protocol","bare":true,"operators":[]' build/filters.jsonl
	grep -Fq '"name":"dns.qname","type":"hostname"' build/filters.jsonl
	timeout 10 build/inspect/inspect --filters extra </dev/null 2>/dev/null ; test $$? = 2
	timeout 10 build/inspect/inspect tests/replay/dns.pcap dns.answer.ttl </dev/null >build/ttl.jsonl
	cmp tests/replay/ttl.jsonl build/ttl.jsonl
	timeout 10 build/inspect/inspect tests/replay/dns.pcap dns.answer.ttl --where udp.src_port=53 </dev/null >build/answer.jsonl
	tail -n 1 tests/replay/ttl.jsonl | cmp - build/answer.jsonl
	timeout 10 build/inspect/inspect tests/replay/dns.pcap --tsv udp.src_port,dns.answer.ttl --where 'ipv4.src=192.0.2.0/24 && frame.contains=6578616d706c65 && dns.answer.ttl>=300' </dev/null >build/answer.tsv
	printf 'packet\tudp.src_port\tdns.answer.ttl\n2\t53\t300\n' | cmp - build/answer.tsv
	timeout 10 build/inspect/inspect tests/replay/dns.pcap --where 'udp.src_port=53 || unknown' </dev/null 2>/dev/null ; test $$? = 2
	$(SMALL_STACK) tests/replay/dns.pcap --conversations </dev/null >build/conversations.jsonl
	grep -Fq '"conversations":1,"skipped_packets":0,"limited_packets":0' build/conversations.jsonl
	$(SMALL_STACK) tests/replay/dns.pcap --endpoints --where dns.answer.ttl </dev/null >build/endpoints.jsonl
	grep -Fq '"port":53,"first":2,"last":2,"conversations":1,"sent":{"packets":1,"captured":"88"' build/endpoints.jsonl
	grep -Fq '"endpoints":2,"conversations":1,"skipped_packets":0,"limited_packets":0' build/endpoints.jsonl
	timeout 10 build/inspect/inspect tests/differential/ntp.pcap --ntp </dev/null >build/ntp.jsonl
	cmp tools/inspect/fixtures/ntp.jsonl build/ntp.jsonl
	timeout 10 build/inspect/inspect tests/differential/ntp.pcap --ntp --where 'ntp.mode=4 && flow.reverse=true' </dev/null >build/ntp-reply.jsonl
	tail -n1 build/ntp.jsonl | cmp - build/ntp-reply.jsonl
	timeout 10 build/inspect/inspect tests/differential/ntp.pcap --ntp --capture-exchanges --where 'ntp.mode=4' </dev/null >build/ntp-pair.pcap
	cmp tests/differential/ntp.pcap build/ntp-pair.pcap
	# A second response contradicts a unique pair even when hidden by the filter.
	tail -c106 tests/differential/ntp.pcap >>build/ntp-pair.pcap
	timeout 10 build/inspect/inspect build/ntp-pair.pcap --ntp --capture-exchanges --where 'frame.number=1' </dev/null >build/ntp-refused 2>build/ntp-diagnostic ; test $$? = 19
	test ! -s build/ntp-refused
	grep -Fq 'incomplete or ambiguous NTP exchange' build/ntp-diagnostic
	timeout 10 build/inspect/inspect tests/replay/dns.pcap --ntp </dev/null >build/ntp-empty.jsonl
	test ! -s build/ntp-empty.jsonl
	timeout 10 build/inspect/inspect tests/differential/ntp.pcap --ntp --latency </dev/null 2>/dev/null ; test $$? = 2
	timeout 10 build/inspect/inspect tests/replay/dns.pcap --dns --where dns.answer.ttl </dev/null >build/dns-question.jsonl
	test "$$(wc -l <build/dns-question.jsonl)" = 1
	grep -Fq '"name":"example.test","request":1,"resolution":6,"delta_ticks":"6"' build/dns-question.jsonl
	$(SMALL_STACK) tools/inspect/fixtures/application.pcap --conversations --where 'tcp.stream=1 && flow.reverse=true' </dev/null >build/tls-match.jsonl
	grep -Fq '"first":9,"last":14' build/tls-match.jsonl
	grep -Fq '"stream":1,"matched_packets":2,"first_match":10,"last_match":14' build/tls-match.jsonl
	timeout 10 build/inspect/inspect tests/replay/dns.pcap --dns --where 'udp.stream=0 && flow.reverse=true' </dev/null | cmp - build/dns-question.jsonl
	status=0; timeout 10 build/inspect/inspect tools/inspect/fixtures/fragments.pcapng --reassemble --where tcp.stream </dev/null >build/invalid-flow.jsonl 2>/dev/null || status=$$?; test $$status = 2
	test ! -s build/invalid-flow.jsonl
	timeout 10 build/inspect/inspect tests/replay/dns.pcap --capture </dev/null >build/capture-copy.pcap
	cmp tests/replay/dns.pcap build/capture-copy.pcap
	timeout 10 build/inspect/inspect tests/replay/dns.pcap --capture --where dns.answer.ttl </dev/null >build/capture-answer.pcap
	{ head -c 24 tests/replay/dns.pcap; tail -c 104 tests/replay/dns.pcap; } | cmp - build/capture-answer.pcap
	timeout 10 build/inspect/inspect tests/replay/dns.pcap --capture --where 'frame.number=2 && frame.offset=128 && frame.status=ok && frame.dns_by_port=true' </dev/null | cmp - build/capture-answer.pcap
	timeout 10 build/inspect/inspect tests/replay/dns.pcap --capture --where tcp.seq </dev/null >build/capture-empty.pcap
	head -c 24 tests/replay/dns.pcap | cmp - build/capture-empty.pcap
	timeout 10 build/inspect/inspect tools/inspect/fixtures/section-selection.pcapng --capture --where frame.contains=450000 </dev/null >build/capture-subset.pcapng
	cmp tools/inspect/fixtures/section-subset.pcapng build/capture-subset.pcapng
	timeout 10 build/inspect/inspect tools/inspect/fixtures/section-selection.pcapng --capture --where 'frame.number=2 && frame.section=1 && frame.interface=0 && frame.time_ticks=66051 && frame.resolution=138 && frame.truncated=true && frame.status=short' </dev/null | cmp - build/capture-subset.pcapng
	timeout 10 build/inspect/inspect tools/inspect/fixtures/section-selection.pcapng --where '!frame.time_ticks && !frame.resolution && frame.offset=60' </dev/null >build/no-time.jsonl
	test "$$(wc -l <build/no-time.jsonl)" = 1
	grep -Fq '"packet":1,"section":0' build/no-time.jsonl
	timeout 10 build/inspect/inspect tools/inspect/fixtures/tcp.pcap --follow 1 </dev/null >build/provenance.jsonl
	! grep -Fq '"hex"' build/provenance.jsonl
	timeout 10 build/inspect/inspect tools/inspect/fixtures/tcp.pcap --follow 1 --hex </dev/null >build/follow.jsonl
	cmp tools/inspect/fixtures/follow.jsonl build/follow.jsonl
	$(SMALL_STACK) tools/inspect/fixtures/export.pcap --follow 1 --sequence </dev/null >build/sequence.jsonl
	grep -Fq '"packets":7,"samples":6,"ahead":0,"behind":0' build/sequence.jsonl
	timeout 10 build/inspect/inspect tools/inspect/fixtures/export.pcap --follow 1 --sequence --hex </dev/null >/dev/null 2>/dev/null ; test $$? = 2
	$(SMALL_STACK) tools/inspect/fixtures/objects.pcap --follow 1 --objects </dev/null >build/reduced-objects.jsonl
	cmp tools/inspect/fixtures/objects.jsonl build/reduced-objects.jsonl
	(ulimit -s 3072; timeout 10 build/inspect/inspect tools/inspect/fixtures/objects.pcap --follow 1 --large --objects) | cmp - tools/inspect/fixtures/objects.jsonl
	timeout 10 build/inspect/inspect tools/inspect/fixtures/objects.pcap --follow 1 --large --object 3 </dev/null >build/refused.bin 2>/dev/null ; test $$? = 11
	test ! -s build/refused.bin
	for arguments in '--objects 1' '--object' '--object 0' '--object 65' '--object 1 extra' '--decoded 1 --max-bytes 0' '--http2' '--http2 --decoded 1 extra' '--http2 --object 1 extra' '--http2 --raw-a'; do timeout 10 build/inspect/inspect tools/inspect/fixtures/objects.pcap --follow 1 --large $$arguments </dev/null >build/refused.bin 2>/dev/null ; test $$? = 2 && test ! -s build/refused.bin || exit 1; done
	(ulimit -s 3072; timeout 10 build/inspect/inspect tools/inspect/fixtures/http2.pcap --follow 1 --large --http2 --object 2) >build/second-large.bin
	printf 'second!' | cmp - build/second-large.bin
	timeout 10 build/inspect/inspect tools/inspect/fixtures/http2.pcap --follow 1 --large --http2 --decoded 2 --max-bytes 7 | cmp - build/second-large.bin
	timeout 10 build/inspect/inspect tools/inspect/fixtures/http2.pcap --follow 1 --large --http2 --decoded 2 --max-bytes 6 >build/refused.bin 2>/dev/null ; test $$? = 4
	test ! -s build/refused.bin
	$(SMALL_STACK) tools/inspect/fixtures/export.pcap --follow 1 --raw-a </dev/null >build/export-a.bin
	printf '\000\377AB\n' | cmp - build/export-a.bin
	timeout 10 build/inspect/inspect tools/inspect/fixtures/export.pcap --follow 1 --raw-b </dev/null >build/export-b.bin
	printf R | cmp - build/export-b.bin
	for side in a b; do (ulimit -s 3072; timeout 10 build/inspect/inspect tools/inspect/fixtures/export.pcap --follow 1 --large --raw-$$side) | cmp - build/export-$$side.bin || exit 1; done
	timeout 10 build/inspect/inspect tools/inspect/fixtures/tcp.pcap --follow 1 --large --raw-a </dev/null >build/refused.bin 2>/dev/null ; test $$? = 9
	test ! -s build/refused.bin
	timeout 10 build/inspect/inspect tools/inspect/fixtures/export.pcap --follow 3 --large --raw-a </dev/null >build/refused.bin 2>/dev/null ; test $$? = 8
	test ! -s build/refused.bin
	cat tools/inspect/fixtures/export.pcap | timeout 10 build/inspect/inspect /dev/stdin --follow 1 --large --raw-a >build/refused.bin 2>/dev/null ; test $$? = 3
	test ! -s build/refused.bin
	{ cat tools/inspect/fixtures/export.pcap; printf X; } >build/bad-tail.pcap
	timeout 10 build/inspect/inspect build/bad-tail.pcap --follow 1 --large --raw-a </dev/null >build/refused.bin 2>/dev/null ; test $$? = 5
	test ! -s build/refused.bin
	timeout 10 build/inspect/inspect tools/inspect/fixtures/export.pcap --follow 1 --large --raw-a extra </dev/null >/dev/null 2>/dev/null ; test $$? = 2
	timeout 10 build/inspect/inspect tools/inspect/fixtures/tcp.pcap --follow 1 --raw-a </dev/null >build/refused.bin 2>/dev/null ; test $$? = 9
	test ! -s build/refused.bin
	timeout 10 build/inspect/inspect tools/inspect/fixtures/export.pcap --follow 1 --raw-a --hex </dev/null >/dev/null 2>/dev/null ; test $$? = 2
	timeout 10 build/inspect/inspect tools/inspect/fixtures/application.pcap --follow 1 --http </dev/null >build/http-stream.jsonl
	grep -Fq '"method":"GET"' build/http-stream.jsonl
	grep -Fq '"opcode":1,"masked":true' build/http-stream.jsonl
	timeout 10 build/inspect/inspect tools/inspect/fixtures/application.pcap --follow 9 --tls </dev/null >build/tls-stream.jsonl
	grep -Fq '"start_packet":12,"end_packet":13,"header":5,"payload":3,"content_type":23' build/tls-stream.jsonl
	timeout 10 build/inspect/inspect tools/inspect/fixtures/fragments.pcapng --reassemble </dev/null >build/fragments.jsonl
	cmp tools/inspect/fixtures/fragments.jsonl build/fragments.jsonl
	timeout 10 build/inspect/inspect tools/inspect/fixtures/fragments.pcapng --reassemble --where 'dns.id=0x1234 && ipv6.destination.length=8' </dev/null >build/selected-fragments.jsonl
	test "$$(wc -l <build/selected-fragments.jsonl)" = 3
	grep -Fq '"kind":"fragment_source","packet":6,"source":5' build/selected-fragments.jsonl
	timeout 10 build/inspect/inspect tools/inspect/fixtures/fragments.pcapng --reassemble --where 'frame.number=6 && frame.link_type=101 && frame.time_ticks=5000000 && frame.length=86 && !frame.offset' </dev/null | cmp - build/selected-fragments.jsonl
	timeout 10 build/inspect/inspect tools/inspect/fixtures/fragments.pcapng --reassemble --where 'ipv6.fragment_more=true' </dev/null >build/stripped-fragment-header.jsonl
	test ! -s build/stripped-fragment-header.jsonl
	timeout 10 build/inspect/inspect tests/replay/dns.pcap --tree --where "dns.answer.ttl >= 300" </dev/null >build/tree.jsonl
	grep -Fq '"name":"dns.answer","parent":5,"offset":72,"file_offset":"200"' build/tree.jsonl
	timeout 10 build/inspect/inspect tests/replay/dns.pcap --stats --where dns.answer.ttl </dev/null >build/stats.jsonl
	grep -Fq '"scanned":2,"scanned_captured":"160","scanned_original":"160","packets":1,"captured":"88"' build/stats.jsonl
	grep -Fq '"parent":5,"name":"dns.answer","packets":1' build/stats.jsonl
	timeout 10 build/inspect/inspect tests/replay/dns.pcap --stats --where 'tcp.seq' </dev/null >build/empty-stats.jsonl
	test "$$(wc -l <build/empty-stats.jsonl)" = 11
	timeout 10 build/inspect/inspect tools/inspect/fixtures/fragments.pcapng --interval 5 </dev/null >build/interval.jsonl
	grep -Fq '"index":"11","late":true,"packets":1' build/interval.jsonl
	grep -Fq '"late":1,"untimed":0,"omitted":0,"saturated":false' build/interval.jsonl
	timeout 10 build/inspect/inspect tools/inspect/fixtures/section-selection.pcapng --interval 5 --where '!frame.time_ticks' </dev/null >build/untimed.jsonl
	grep -Fq '"index":null,"late":false,"packets":1' build/untimed.jsonl
	grep -Fq '"scanned":2,"packets":1' build/untimed.jsonl
	timeout 10 build/inspect/inspect tests/replay/dns.pcap --interval 0 </dev/null 2>/dev/null ; test $$? = 2
	timeout 10 build/inspect/inspect tests/replay/dns.pcap --interval 18446744073709551616 </dev/null 2>/dev/null ; test $$? = 2
	timeout 10 build/inspect/inspect tools/inspect/fixtures/tcp.pcap --follow 2 </dev/null 2>/dev/null ; test $$? = 8
	timeout 10 build/inspect/inspect tools/inspect/fixtures/tcp.pcap --follow 18446744073709551616 </dev/null 2>/dev/null ; test $$? = 2
	(ulimit -s 3072; printf 'summary\npacket 1\ntree 2\nbytes 1 0 14\nquit\n' | timeout 10 build/inspect/inspect tests/replay/dns.pcap --session) >build/session.jsonl
	grep -Fq '"kind":"session_ready","indexed":2,"packets":2,"capacity":65536,"truncated":false,"flows":1' build/session.jsonl
	grep -Fq '"kind":"session_bytes","packet":1,"captured":72,"offset":0,"length":14,"hex":"0200000000020200000000010800"' build/session.jsonl
	grep -Fq '"kind":"session_closed","requests":4' build/session.jsonl
	sed -n '3p' build/session.jsonl >build/session-p1.jsonl
	timeout 10 build/inspect/inspect tests/replay/dns.pcap </dev/null | head -n 1 | cmp - build/session-p1.jsonl
	sed -n '4p' build/session.jsonl >build/session-t2.jsonl
	timeout 10 build/inspect/inspect tests/replay/dns.pcap --tree </dev/null | tail -n 1 | cmp - build/session-t2.jsonl
	(ulimit -s 3072; printf 'packet 2\npacket 3\nquit\n' | timeout 10 build/inspect/inspect tools/inspect/fixtures/application.pcap --session --capacity 2) >build/session-cap.jsonl
	grep -Fq '"kind":"session_ready","indexed":2,"packets":14,"capacity":2,"truncated":true' build/session-cap.jsonl
	grep -Fq '"kind":"session_error","code":8,"message":"packet number out of range"' build/session-cap.jsonl
	cat tests/replay/dns.pcap | timeout 10 build/inspect/inspect /dev/stdin --session >build/refused.bin 2>/dev/null ; test $$? = 3
	test ! -s build/refused.bin
	timeout 10 build/inspect/inspect tests/replay/dns.pcap --session --capacity 0 </dev/null 2>/dev/null ; test $$? = 2
	rm -f build/session-dns.idx
	(ulimit -s 3072; printf 'summary\npacket 1\nquit\n' | timeout 10 build/inspect/inspect tests/replay/dns.pcap --session --index-file build/session-dns.idx) >build/session-idx1.jsonl
	grep -Fq '"index_source":"built"' build/session-idx1.jsonl
	(ulimit -s 3072; printf 'summary\npacket 1\nquit\n' | timeout 10 build/inspect/inspect tests/replay/dns.pcap --session --index-file build/session-dns.idx) >build/session-idx2.jsonl
	grep -Fq '"index_source":"loaded"' build/session-idx2.jsonl
	tail -n +2 build/session-idx1.jsonl >build/session-idx1.body
	tail -n +2 build/session-idx2.jsonl | cmp - build/session-idx1.body
	timeout 10 build/inspect/inspect tests/replay/dns.pcap --session --index-file tests/replay/dns.pcap </dev/null >build/refused.bin 2>/dev/null ; test $$? = 5
	test ! -s build/refused.bin
	(ulimit -s 3072; timeout 10 build/inspect/inspect tools/inspect/fixtures/application.pcap --decode auto </dev/null) >build/auto.jsonl
	grep -Fq '"protocol":"http1","provenance":"negotiated","confidence":95,"negotiated":"websocket"' build/auto.jsonl
	(ulimit -s 3072; timeout 10 build/inspect/inspect tools/inspect/fixtures/application.pcap --decode auto --port-fallback </dev/null) >build/auto-fb.jsonl
	grep -Fq '"protocol":"tls","provenance":"port","confidence":50' build/auto-fb.jsonl
	timeout 10 build/inspect/inspect tests/replay/dns.pcap --tsv dns.id,ipv4.length --where 'dns.qname ~= "^ex[a-z]+\.test$$" && ipv4.length - ipv4.header_length >= 50' </dev/null >build/regex-arith.tsv
	printf 'packet\tdns.id\tipv4.length\n2\t4660\t74\n' | cmp - build/regex-arith.tsv
	timeout 10 build/inspect/inspect tests/replay/dns.pcap --where 'dns.qname ~= "[bad"' </dev/null 2>/dev/null ; test $$? = 2
	(ulimit -s 3072; cat tools/inspect/fixtures/application.pcap | timeout 10 build/inspect/inspect /dev/stdin --stream --flush-every 5) >build/stream-app.jsonl
	grep -Fq '"kind":"flow_open","packet":1,' build/stream-app.jsonl
	grep -Fq '"kind":"heuristic_detection","packet":' build/stream-app.jsonl
	grep -Fq '"protocol":"http1","provenance":"negotiated","negotiated":"websocket"' build/stream-app.jsonl
	grep -Fq '"kind":"summary","reason":"checkpoint","packets":5,' build/stream-app.jsonl
	grep -Fq '"kind":"summary","reason":"eof","packets":14,"matched":14,' build/stream-app.jsonl
	cat tests/replay/dns.pcap | timeout 10 build/inspect/inspect /dev/stdin --stream --where 'dns.qname ~= "^example\.test$$"' >build/stream-dns.jsonl
	grep -Fq '"kind":"packet","packet":1,' build/stream-dns.jsonl
	grep -Fq '"kind":"summary","reason":"eof","packets":2,"matched":2,' build/stream-dns.jsonl
	timeout 10 build/inspect/inspect tests/replay/dns.pcap --stream --flush-every 0 </dev/null 2>/dev/null ; test $$? = 2
	timeout 10 build/inspect/inspect tests/replay/dns.pcap --stream --where 'dns.qname ~= "[bad"' </dev/null 2>/dev/null ; test $$? = 2
	(ulimit -s 3072; cat tests/replay/dns.pcap | timeout 10 build/inspect/inspect /dev/stdin --stream --protobuf) >build/stream-dns.pb
	test -s build/stream-dns.pb && test "$$(od -An -tx1 -N1 build/stream-dns.pb | tr -d ' \n')" = "0a"
	(ulimit -s 3072; printf 'summary\npacket 1\nbytes 1 0 14\nquery udp.dst_port=53\nquit\n' | timeout 10 build/inspect/inspect tests/replay/dns.pcap --session --protobuf) >build/session-dns.pb
	test -s build/session-dns.pb && test "$$(od -An -tx1 -N1 build/session-dns.pb | tr -d ' \n')" = "0a"
	timeout 10 build/inspect/inspect tests/replay/dns.pcap --session --protobuf --protobuf </dev/null 2>/dev/null ; test $$? = 2
	timeout 10 build/inspect/inspect tests/replay/dns.pcap --stream --protobuf --protobuf </dev/null 2>/dev/null ; test $$? = 2
	(ulimit -s 3072; timeout 10 build/inspect/inspect tools/inspect/fixtures/hello.pcap --fingerprints </dev/null) >build/fingerprints.jsonl
	grep -Fq '"kind":"tls_fingerprint","direction":"client","first":1,"packet":4,"src_port":54332,"dst_port":38443,"sni":"fixture.test","ja3":"e76a0f62365580e0413c3dbc1ba4bf8d"' build/fingerprints.jsonl
	grep -Fq '"ja4":"t13d0312h2_55b375c5d22e_199193a2bd39"' build/fingerprints.jsonl
	grep -Fq '"ja3s":"15af977ce25de452b96affa2addb1036"' build/fingerprints.jsonl
	grep -Fq '"ja4s":"t130200_1302_a56c5b993250"' build/fingerprints.jsonl
	grep -Fq '"kind":"x509_certificate","first":14,"packet":19,"number":1,"count":1,"length":416,"x509_version":3,"serial_hex":"2544587478eafebcce4aad9e12a3d88048863d30","signature_algorithm":"ecdsa-with-SHA256","issuer_cn":"fixture.test","subject_cn":"fixture.test"' build/fingerprints.jsonl
	grep -Fq '"spki_sha256":"22531102fa79f9390c1238e582c6b663acd861e87c25f444073a54af9b24500d","cert_sha256":"6c213f6ea07fb22cd8d0cdfb3ba7766490341f7b0b5bc91f559fee5b331c1d9f"' build/fingerprints.jsonl
	grep -Fq '"kind":"fingerprint_summary","packets":27,"client_fingerprints":2,"server_fingerprints":2,"certificates":1' build/fingerprints.jsonl
	timeout 10 build/inspect/inspect tools/inspect/fixtures/hello.pcap --fingerprints extra </dev/null 2>/dev/null ; test $$? = 2



