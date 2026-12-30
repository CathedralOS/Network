# Permute packet order in checked captures without editing any frame.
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
	mkdir -p "$$dir"
	replay_ranges() {
	    local source=$$1 output=$$2 range
	    shift 2
	    timeout 10 $(EDITCAP) -r -F pcap "$$source" "$$output" "$$1"
	    shift
	    for range in "$$@"; do
	        timeout 10 $(EDITCAP) -r -F pcap "$$source" "$$dir/part" "$$range"
	        tail -c +25 "$$dir/part" >>"$$output"
	    done
	}
	for family in 4 6; do
	    gzip -dc examples/resources/dns/resources-$$family.pcap.gz >"$$dir/guest"
	    input="$$dir/reordered-$$family"
	    # Move the third segment of the first GET before the second.
	    timeout 10 $(TSHARK) -n -r "$$dir/guest" -Y 'tcp.stream==1 && tcp.len>0 && tcp.dstport==18184' -T fields -e frame.number >"$$dir/segments"
	    test "$$(wc -l <"$$dir/segments")" = 3
	    middle=$$(sed -n '2p' "$$dir/segments")
	    end=$$(tail -1 "$$dir/segments")
	    replay_ranges "$$dir/guest" "$$input" "1-$$((middle-1))" "$$end" "$$middle-$$((end-1))" "$$((end+1))-9999"
	    timeout 10 $(TSHARK) -n -r "$$input" -o tcp.reassemble_out_of_order:TRUE -d tcp.port==18184,http \
	      -Y 'http.request.method || http.response.code' -T fields -e frame.number -e tcp.stream -e http.request.method -e http.response.code >"$$dir/reference"
	    test "$$(wc -l <"$$dir/reference")" = 8
	    timeout 10 $(INSPECT) /dev/stdin --decode http 18184 --tsv tcp.stream,http.request.method,http.response.code --reorder \
	      <"$$input" | tail -n+2 | diff -u "$$dir/reference" -
	    timeout 10 $(INSPECT) "$$input" --decode http 18184 --reorder --flows 4097 --where 'tcp.stream=1' |
	      jq -es --argjson middle "$$middle" 'length==3 and .[0].packet==($$middle+1) and .[0].reorder_source==$$middle and .[1]."http.request_in"==.[0].packet and .[1].reorder_source==null and .[-1].reorder_released==1 and .[-1].gap==0 and .[-1].duplicate_segments>0'
	    timeout 10 $(INSPECT) "$$input" --decode http 18184 --reorder --where "frame.number=$$middle" | jq -es 'length==1 and .[0].selected==0'
	    timeout 10 $(INSPECT) "$$input" --decode http 18184 --reorder --where "frame.number=$$((middle+1))" | jq -es 'length==2 and .[0]."http.request.method"=="GET"'
	    timeout 10 $(TSHARK) -n -r "$$input" -Y 'tcp.stream==1' -T fields -e frame.number >"$$dir/stream"
	    timeout 10 $(EDITCAP) -r -F pcap "$$input" "$$dir/expected" $$(cat "$$dir/stream")
	    timeout 10 $(INSPECT) "$$input" --decode http 18184 --capture-flows --reorder --flows 4097 \
	      --where "tcp.stream=1 && frame.number=$$((middle+1)) && http.request.method=GET" | cmp - "$$dir/expected"
	    timeout 10 $(INSPECT) "$$input" --decode http 18184 | jq -es '.[-1].gap>0 and .[-1].reorder_held==null'
	done
	# One missing length byte blocks two questions in the same segment.
	replay_ranges tests/differential/tcp-dns.pcap "$$dir/dns" 1-2 4 3 5-9
	timeout 10 $(TSHARK) -n -r "$$dir/dns" -o tcp.reassemble_out_of_order:TRUE -Y dns -T fields -e frame.number -e tcp.stream -e dns.id -e dns.response_to |
	  awk -F '\t' 'BEGIN {OFS=FS} {answers=split($$3,identifiers,","); for (message=1;message<=answers;message++) print $$1,$$2,identifiers[message],$$4}' >"$$dir/reference"
	timeout 10 $(INSPECT) "$$dir/dns" --decode dns 53 --reorder >"$$dir/messages"
	jq -r 'select(.packet)|[.packet,."tcp.stream",."dns.id",."dns.response_to"]|@tsv' "$$dir/messages" |
	  awk -F '\t' 'BEGIN {OFS=FS} {$$3=sprintf("0x%04x",$$3); print}' | diff -u "$$dir/reference" -
	jq -es 'length==5 and map(.reorder_source)==[3,3,null,null,null] and .[-1].fin==2' "$$dir/messages"

	timeout 10 $(INSPECT) "$$dir/dns" --decode dns 53 --interval 1 --reorder | jq -es '.[0].events==2 and .[0].packets==1 and .[0].captured=="41" and .[-1].selected==4'
	timeout 10 $(INSPECT) "$$dir/dns" --decode dns 53 --capture-flows --reorder --flows 1 \
	  --where 'dns.id=45057 && frame.number=4' | cmp - "$$dir/dns"
	for mode in full pressure pending reset held disputed fin duplicate covered late resident reuse; do
	    profile=http
	    expected=9
	    case $$mode in
	        full|duplicate|covered) expected=0;;
	        pressure) expected=4;;
	        resident) profile=resp;;
	        reuse) profile=resp; expected=0;;
	    esac
	    status=0
	    LC_ALL=C awk -v mode="$$mode" -f tests/differential/stream-records.awk -f tests/differential/reorder.awk |
	      timeout 10 $(INSPECT) /dev/stdin --decode "$$profile" 38080 --reorder >"$$dir/$$mode.rows" 2>"$$dir/$$mode.err" || status=$$?
	    test "$$status" = "$$expected"
	    if ((expected)) && [[ $$profile == http ]]; then
	        status=0
	        LC_ALL=C awk -v mode="$$mode" -f tests/differential/stream-records.awk -f tests/differential/reorder.awk >"$$dir/input"
	        timeout 10 $(INSPECT) "$$dir/input" --decode http 38080 --capture-flows --reorder \
	          --where http.request >"$$dir/selected" 2>/dev/null || status=$$?
	        test "$$status" = "$$expected"
	        test ! -s "$$dir/selected"
	    fi
	done
	jq -es 'length==3 and .[0].packet==131 and .[0].reorder_source==3 and .[1]."http.request_in"==131 and .[-1].reorder_peak==128 and .[-1].reorder_released==128' "$$dir/full.rows"
	jq -es 'length==1 and .[0].reorder_peak==128 and .[0].reorder_first_limit==131 and .[0].reorder_discarded==128' "$$dir/pressure.rows"
	jq -es 'length==1 and .[0].reorder_pending==1 and .[0].reorder_first_pending==3' "$$dir/pending.rows"
	jq -es 'length==1 and .[0].reorder_pending==0 and .[0].reorder_discarded==1' "$$dir/reset.rows"
	for mode in held disputed fin; do
	    jq -es 'length==1 and .[0].reorder_first_conflict==4 and .[0].reorder_disputed_source==3 and .[0].reorder_released==0' "$$dir/$$mode.rows"
	done
	jq -es 'length==3 and .[0].reorder_source==3 and .[0].packet==5 and .[-1].reorder_duplicates==1' "$$dir/duplicate.rows"
	jq -es 'length==3 and .[0].reorder_source==null and .[-1].reorder_duplicates==1 and .[-1].reorder_released==0' "$$dir/covered.rows"
	jq -es 'length==2 and .[0].packet==4 and .[1].reorder_first_failure==5 and .[1].conflicting_repeats==1' "$$dir/late.rows"
	jq -es 'length==1 and .[0].reorder_pending==128 and .[0].reorder_first_pending==3' "$$dir/resident.rows"
	tail -2 "$$dir/reuse.rows" | jq -es '.[0].packet==8194 and .[0].reorder_source==8193 and .[1].messages==4096 and .[1].reorder_peak==1 and .[1].reorder_released==4096'
	# Missing prior bytes are distinct from a mismatch in the retained tail.
	for damage in none tail; do
	    status=0
	    LC_ALL=C awk -v pressure=31 -v damage="$$damage" -f tests/differential/stream-records.awk -f tests/differential/large-repeats.awk |
	      timeout 10 $(INSPECT) /dev/stdin --decode web 38080 --transfers --reorder >"$$dir/$$damage" 2>/dev/null || status=$$?
	    test "$$status" = 9
	done
	jq -es 'length==1 and .[0].reorder_first_failure==99 and .[0].unverified_repeats==1 and .[0].transfers==0' "$$dir/none"
	jq -es 'length==1 and .[0].reorder_first_failure==99 and .[0].conflicting_repeats==1 and .[0].transfers==0' "$$dir/tail"
	for options in '--decode dns 53 --capture --reorder' '--decode web 80 --object --reorder --where frame.number=1' \
	    '--tcp --reorder' '--decode quic 443 --reorder' '--timeline quic:443 --reorder' '--timeline dns:53 --reorder --capture' '--follow 1 --large --decode dns --reorder' \
	    '--decode dns 53 --reorder --reorder' '--decode dns 53 --flows 10 --reorder' '--reorder'; do
	    status=0
	    timeout 10 $(INSPECT) "$$dir/dns" $$options >"$$dir/refused" 2>/dev/null || status=$$?
	    test "$$status" = 2 && test ! -s "$$dir/refused"
	done
