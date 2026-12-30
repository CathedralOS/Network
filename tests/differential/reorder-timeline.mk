# Use reordered-payload's generated captures and compare each event
# against TShark, including the frame that releases queued bytes.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
D ?= build/differential
INSPECT ?= build/inspect/inspect
TSHARK ?= tshark
EDITCAP ?= editcap
.PHONY: check
check:
	ulimit -s 3072
	dir=$(D)/reorder
	for family in 4 6; do
	    input="$$dir/reordered-$$family"
	    timeout 10 $(TSHARK) -n -r "$$input" -o tcp.reassemble_out_of_order:TRUE -d tcp.port==18184,http \
	      -Y 'dns || tcp.flags.syn==1 || tcp.flags.fin==1 || tcp.flags.reset==1 || http.request.method || http.response.code' \
	      -T fields -e frame.number -e frame.time_epoch -e udp.stream -e tcp.stream -e dns.id -e http.request.method -e http.response.code >"$$dir/mixed-reference"
	    test "$$(wc -l <"$$dir/mixed-reference")" = 24
	    timeout 10 $(INSPECT) /dev/stdin --timeline dns:53,web:18184 --reorder --flows 8192 <"$$input" >"$$dir/mixed"
	    jq -r 'select(.packet)|[.packet,."frame.time_epoch",."udp.stream",."tcp.stream",."dns.id",."web.request.method",."web.response.status"]|@tsv' "$$dir/mixed" |
	      awk 'BEGIN {FS=OFS="\t"} $$5!="" {$$5=sprintf("0x%04x",$$5)} {print}' | diff -u "$$dir/mixed-reference" -
	    delivery=$$(awk -F '\t' '$$4=="1" && $$6=="GET" {print $$1}' "$$dir/mixed-reference")
	    # The filtered request still names its excluded suffix. A reply
	    # selected by itself retains the delivery frame of its request.
	    timeline() { timeout 10 $(INSPECT) "$$input" --timeline dns:53,web:18184 "$$@"; }
	    timeline --reorder --where "frame.number=$$delivery" |
	      jq -es --argjson packet "$$delivery" 'length==2 and .[0].packet==$$packet and .[0].reorder_source==$$packet-1 and .[0].time_reversed==1 and .[-1].events==24 and .[-1].selected==1 and .[-1].reorder_released==1'
	    timeline --reorder --where "frame.number=$$((delivery-1))" |
	      jq -es 'length==1 and .[0].selected==0 and .[0].reorder_held==1'
	    timeline --reorder --where "tcp.stream=1 && frame.number>$$delivery" |
	      jq -es --argjson packet "$$delivery" 'any(.[]; ."web.request_in"==$$packet and ."web.response.status"==200) and all(.[]; .reorder_source==null)'
	    timeline --stats --reorder --where "frame.number=$$delivery" |
	      jq -es '.[0].events==0 and .[1].packets==1 and .[1].events==1 and .[-1].dns_datagrams==2 and .[-1].dns_messages==2'
	    timeline --interval 0.000001 --reorder --where "frame.number=$$delivery" |
	      jq -es --argjson packet "$$delivery" 'length==2 and .[0].first_packet==$$packet and .[0].last_packet==$$packet and .[0].application_events==1 and .[-1].interval_packets==1'
	done

	# QUIC and DNS datagrams never enter the TCP queue.
	gzip -dc tests/differential/quic-flight.pcap.gz >"$$dir/mixed-quic"
	for capture in "$$dir/mixed-quic" "$$dir/dns" "$$dir/reordered-4"; do
	    timeout 10 $(EDITCAP) -F pcapng "$$capture" "$$dir/mixed-section"
	    cat "$$dir/mixed-section"
	done | timeout 10 $(INSPECT) /dev/stdin --timeline quic:18853,dns:53,web:18184 --reorder >"$$dir/mixed-protocols"
	jq -es '([.[]|select(.kind=="quic_long")]|length)==80 and all(.[]|select(."udp.stream"); .reorder_source==null) and ([.[]|select(.service=="dns" and .reorder_source)]|length)==2 and .[-1].events==112 and .[-1].reorder_held==2 and .[-1].reorder_released==2 and .[-1].reorder_pending==0' "$$dir/mixed-protocols"

	# FIN stays on the observed packet even when the payload waits.
	# A repeated physical packet has its own FIN, a queue release does not.
	for mode in full duplicate pending disputed pressure; do
	    result=0
	    LC_ALL=C awk -v mode="$$mode" -f tests/differential/stream-records.awk -f tests/differential/reorder.awk |
	      timeout 10 $(INSPECT) /dev/stdin --timeline dns:53,web:38080 --reorder >"$$dir/$$mode.timeline" 2>/dev/null || result=$$?
	    case "$$mode" in
	        pending|disputed) test $$result = 9;;
	        pressure) test $$result = 4;;
	        *) test $$result = 0;;
	    esac
	done
	jq -es '[.[]|select(.kind=="tcp_control")|.packet]==[1,2,3,132] and .[3].packet==131 and .[3].reorder_source==3 and .[-1].reorder_released==128' "$$dir/full.timeline"
	jq -es '[.[]|select(.kind=="tcp_control")|.packet]==[1,2,3,4,6] and .[4].packet==5 and .[4].reorder_source==3 and .[-1].reorder_duplicates==1' "$$dir/duplicate.timeline"
	jq -es '.[-1].reorder_first_pending==3 and .[-1].controls==3' "$$dir/pending.timeline"
	jq -es 'all(.[]; .kind!="web_message") and .[-1].reorder_first_conflict==4 and .[-1].reorder_disputed_source==3' "$$dir/disputed.timeline"
	jq -es '.[-1].reorder_discarded==128 and .[-1].reorder_first_limit==131 and .[-1].exhausted==1' "$$dir/pressure.timeline"

	# Reuse the queue across many interval boundaries. Each pair of
	# segments yields one command on the delivery frame.
	LC_ALL=C awk -v mode=reuse -f tests/differential/stream-records.awk -f tests/differential/reorder.awk |
	  timeout 15 $(INSPECT) /dev/stdin --timeline dns:53,resp:38080,quic:443 --interval 0.000064 --reorder >"$$dir/reuse.timeline"
	jq -es 'length==130 and ([.[:-1][].packets]|add)==8194 and ([.[:-1][].application_events]|add)==4096 and .[-1].controls==2 and .[-1].reorder_peak==1 and .[-1].reorder_released==4096 and .[-1].reorder_pending==0' "$$dir/reuse.timeline"
