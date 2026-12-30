# Reuse timeline's unmodified guest recordings, section boundaries,
# untimed frame and control packets on a backwards clock.
.PHONY: service-intervals
compare: service-intervals
service-intervals: timeline
	ulimit -s 3072; for family in 4 6; do \
	  gzip -dc examples/resources/dns/resources-$$family.pcap.gz >$(TIMELINE)/interval-source; \
	  timeout 12 $(TSHARK) -n -r $(TIMELINE)/interval-source -d tcp.port==18184,http -T fields \
	    -e frame.number -e frame.time_relative -e frame.cap_len -e frame.len -e tcp.srcport -e tcp.dstport -e udp.srcport -e udp.dstport \
	    -e tcp.flags.syn -e tcp.flags.fin -e tcp.flags.reset -e dns.id -e http.request.method -e http.response.code >$(TIMELINE)/interval-reference; \
	  for cutoff in 0 40; do \
	    awk -v cutoff=$$cutoff -f $(SRC)/service-intervals.awk $(TIMELINE)/interval-reference | sort -n -k1,1 -k2,2 >$(TIMELINE)/interval-golden; \
	    timeout 10 $(INSPECT) /dev/stdin --timeline dns:53,web:18184,tls:443 --interval 0.125 --where "frame.number>$$cutoff" <$(TIMELINE)/interval-source >$(TIMELINE)/groups; \
	    jq -r 'select(.kind=="service_interval")|[.port,.index,.packets,.client_packets,.server_packets,.tcp_packets,.udp_packets,.captured,.original,.first_packet,.last_packet,.event_packets,.tcp_controls,.application_events]|@tsv' $(TIMELINE)/groups | sort -n -k1,1 -k2,2 | diff -u $(TIMELINE)/interval-golden -; \
	    jq -es 'any(.[]; .events==0 and .packets>0) and all(.[:-1][]; .events==.tcp_controls+.application_events) and ([.[:-1][].packets]|add)==.[-1].interval_packets and ([.[:-1][].events]|add)==.[-1].selected and .[-1].events==24' $(TIMELINE)/groups; \
	  done; \
	done
	timeout 10 $(INSPECT) $(TIMELINE)/combined --timeline dns:53,web:18184,web:38082,tls:38443,quic:18853,git:19418,resp:16379 --interval 0.125 --flows 8192 | jq -es '([.[:-1][].events]|add)==241 and ([.[:-1][].tcp_controls]|add)==40 and ([.[:-1][].packets]|add)==333 and .[-1].scanned==355 and .[-1].interval_omitted_packets==0 and .[-1].selected==241'
	timeout 10 $(INSPECT) $(TIMELINE)/controls --timeline resp:38080 --interval 0.000000001 | jq -es '[.[:-1][].index]==["-9000","-8000","-7000","0"] and .[0].start_epoch=="1700000000.000001000" and .[1].events==2 and .[1].packets==1 and .[1].event_packets==1 and .[-1].interval_late==3 and .[-1].selected==6'
	timeout 10 $(INSPECT) tools/segments/fixtures/clocks.pcapng --timeline dns:58322 --interval 0.001 | jq -es '[.[:-1][]|[.section,.interface,.index,.start_epoch]]==[[0,1,"0","0.000000000"],[0,1,"2000","2.000000000"],[0,0,"0","1.000123000"],[1,0,"0","4.000000000"]]'
	for section in {1..65}; do cat $(TIMELINE)/untimed; done >$(TIMELINE)/clock-limit
	rc=0; timeout 10 $(INSPECT) $(TIMELINE)/clock-limit --timeline dns:53 --interval 1 >$(TIMELINE)/untimed-rows 2>/dev/null || rc=$$?; test $$rc = 4
	jq -es 'length==65 and all(.[:-1][]; .index==null and .start_epoch==null and .packets==1) and .[-1].interval_untimed==64 and .[-1].interval_omitted_packets==1 and .[-1].interval_omitted_events==1 and .[-1].exhausted==1' $(TIMELINE)/untimed-rows
	# Require output from the first 256 PINGs before sending the rest.
	# Header 24 + two 56-byte SYN records + 256 records of 70 bytes.
	LC_ALL=C awk -f $(SRC)/stream-records.awk -f $(SRC)/service-traffic.awk >$(TIMELINE)/live
	: >$(TIMELINE)/live-rows
	ulimit -s 3072; { head -c 18056 $(TIMELINE)/live; timeout 6 bash -c 'until test -s "$$1"; do sleep .02; done' bash $(TIMELINE)/live-rows; tail -c +18057 $(TIMELINE)/live; } | \
	  timeout 15 $(INSPECT) /dev/stdin --timeline resp:38080 --interval 0.000128 >$(TIMELINE)/live-rows
	jq -es 'length==258 and all(.[:-2][]; .packets==128 and .events==128) and .[0].application_events==126 and .[1].first_packet==129 and .[1].start_epoch=="1700000000.000129000" and .[-2].index=="256" and .[-2].packets==2 and .[-1].interval_packets==32770 and .[-1].selected==32770' $(TIMELINE)/live-rows
	@for options in '--interval 0' '--interval 0.0000000001' '--interval' '--stats --interval 1' '--interval 1 --stats' '--interval 1 --sum tcp.len' '--interval 1 --where tls.record.length'; do \
	  rc=0; timeout 10 $(INSPECT) $(TIMELINE)/controls --timeline resp:38080 $$options >$(TIMELINE)/interval-refused 2>/dev/null || rc=$$?; \
	  test $$rc = 2; test ! -s $(TIMELINE)/interval-refused; \
	done
