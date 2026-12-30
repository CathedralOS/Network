.PHONY: tls-events
TLS_INPUT = tools/inspect/fixtures/hello.pcap
tls-events:
	mkdir -p $(D)
	timeout 10 $(TSHARK) -n -r $(TLS_INPUT) -d tcp.port==38443,tls -Y 'tls.handshake.type in {1,2}' -T fields -E occurrence=f -e frame.number -e tcp.stream -e tls.handshake.type -e tls.handshake.length -e tls.record.length >$(D)/event-hellos.reference
	ulimit -s 6144 && timeout 10 $(INSPECT) $(TLS_INPUT) --decode tls 38443 --tsv tcp.stream,tls.handshake.type,tls.handshake.length,tls.record.length --where 'tcp.port=38443 && tls.handshake.type in {1,2}' >$(D)/event-hellos.tsv
	test "$$(wc -l <$(D)/event-hellos.reference)" = 4
	tail -n+2 $(D)/event-hellos.tsv | diff -u $(D)/event-hellos.reference -
	timeout 10 $(TSHARK) -n -r $(TLS_INPUT) -d tcp.port==38443,tls -Y tls.record.length -T fields -e frame.number -e tls.record.length | awk -F '\t' '{n=split($$2,v,","); for(i=1;i<=n;i++) print $$1 "\t" v[i]}' >$(D)/event-records.reference
	timeout 10 $(INSPECT) $(TLS_INPUT) --decode tls 38443 --tsv tls.record.length | tail -n+2 | diff -u $(D)/event-records.reference -
	timeout 10 $(INSPECT) $(TLS_INPUT) --decode tls 38443 --where 'tls.handshake.offered_tls13=true && tls.handshake.alpn_h2 && !flow.reverse=true' | jq -es 'length==2 and .[0].packet==4 and .[0]["tls.handshake.server_name_length"]==12 and .[1].kind=="tls_summary" and .[1].selected==1 and .[1].records==23 and .[1].hellos==4 and .[1].fin==4'
	timeout 10 $(INSPECT) $(TLS_INPUT) --decode tls 38443 --tsv flow.first,tls.handshake.selected_version,tls.handshake.ciphersuite --where 'flow.reverse=true && tls.handshake.type=2' | tail -n+2 | cmp - <(printf '6\t1\t772\t4866\n19\t14\t\t49196\n')
	timeout 10 $(EDITCAP) $(TLS_INPUT) $(D)/event-gap.pcapng 4
	timeout 10 $(INSPECT) $(D)/event-gap.pcapng --decode tls 38443 | jq -es '.[-1].gap==1 and .[-1].fin==3 and .[-1].hellos==3'
	timeout 10 $(EDITCAP) $(TLS_INPUT) $(D)/event-mid.pcapng 1
	timeout 10 $(INSPECT) $(D)/event-mid.pcapng --decode tls 38443 | jq -es '.[-1].midstream==1 and .[-1].fin==3'
	timeout 10 $(EDITCAP) -s 110 $(TLS_INPUT) $(D)/event-cut.pcapng
	timeout 10 $(INSPECT) $(D)/event-cut.pcapng --decode tls 38443 | jq -es 'length==1 and .[0].truncated==4 and .[0].records==0'
	timeout 10 $(INSPECT) --filters | jq -es '[.[]|select(.scope=="tls" and .tsv==true)]|length==24'
	for args in '--where tls.record.length' '--tsv tls.handshake.type' '--decode tls 0' '--decode tls 65536' '--decode tls 443 --tsv' '--decode unknown 443' '--decode tls 443 --tsv tls.record.length@offset' '--decode tls 443 --where tls.unknown'; do \
	  rc=0; timeout 10 $(INSPECT) $(TLS_INPUT) $$args >$(D)/event-bad 2>/dev/null || rc=$$?; test "$$rc" = 2 && test ! -s $(D)/event-bad || exit 1; \
	done
