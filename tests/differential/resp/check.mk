# This target reads a checked-in recording only. No live service required.
.PHONY: resp
compare: resp
RESP := $(D)/resp
resp:
	mkdir -p $(RESP)
	gzip -dc $(SRC)/resp/redis.pcap.gz >$(RESP)/redis.pcap
	timeout 10 $(TSHARK) -n -r $(RESP)/redis.pcap -Y '!(ip.src==127.0.0.1 && ip.dst==127.0.0.1 && tcp.port==16379)' -T fields -e frame.number >$(RESP)/foreign
	test ! -s $(RESP)/foreign
	ulimit -s 3072; timeout 10 $(INSPECT) $(RESP)/redis.pcap --decode resp 16379 >$(RESP)/events
	jq -es 'length==23 and .[-1].kind=="resp_summary" and .[-1].commands==11 and .[-1].server_messages==11 and .[-1].fin==4 and .[0].packet==6 and .[0]."resp.start_packet"==4 and .[0]."resp.length"==14 and .[1]."resp.offset"==14 and .[2]."resp.type"==42 and (tostring|test("fixture|missing|PING|PONG|EXEC|ERR value|QUEUED")|not)' $(RESP)/events
	# Match all 22 command and reply rows against the one-pass peer check.
	ulimit -s 4096; for first in 1 13; do \
	  timeout 10 $(INSPECT) $(RESP)/redis.pcap --follow $$first --large --decode resp >$(RESP)/flow-$$first; \
	  jq -es '.[-1].fin==2 and .[-1].messages==(length-1)' $(RESP)/flow-$$first; \
	  jq -c --argjson first "$$first" 'select(."flow.first"==$$first)' $(RESP)/events | diff -u <(head -n-1 $(RESP)/flow-$$first) -; \
	done
	timeout 10 $(INSPECT) $(RESP)/redis.pcap --follow 1 --large --decode resp --values resp.type --where 'resp.client=1' | jq -es '.[-2].rows==10 and .[-2].packets==1 and .[-1].selected==10'
	# Skip partial arrays without any complete bulk child. TShark can
	# report the opening array length again in its reassembled frame.
	timeout 10 $(TSHARK) -n -r $(RESP)/redis.pcap -d tcp.port==16379,resp -Y 'tcp.dstport==16379 && resp.bulk_string.length' \
	  -T fields -e frame.number -e tcp.stream -e resp.array.length -e resp.bulk_string.length | \
	  awk -F '\t' 'BEGIN{OFS=FS} {arguments=split($$3,width,","); split($$4,bytes,","); cursor=1; for (command=1;command<=arguments;command++){total=0; for (part=1;part<=width[command];part++) total+=bytes[cursor++]; print $$1,$$2,command,width[command],total}}' >$(RESP)/commands.tsv
	timeout 10 $(INSPECT) $(RESP)/redis.pcap --decode resp 16379 --tsv tcp.stream,resp.number,resp.array.length,resp.bulk_bytes --where 'resp.client=1' | \
	  tail -n+2 | diff -u $(RESP)/commands.tsv -
	timeout 10 $(TSHARK) -n -r $(RESP)/redis.pcap -d tcp.port==16379,resp -Y 'tcp.srcport==16379 && tcp.len>0' \
	  -T fields -e frame.number -e tcp.len -e resp.bulk_string.length -e resp.string -e resp.error -e resp.array.length -e resp.integer | \
	  awk -F '\t' 'BEGIN{OFS=FS} {count=split($$3,bytes,","); total=nulls=0; for (part=1;part<=count;part++) if(bytes[part]<0) nulls++; else total+=bytes[part]; errors=split($$5,failures,","); items=count+split($$4,strings,",")+errors+split($$6,arrays,",")+split($$7,integers,","); print $$1,$$2,total,nulls,items,errors}' >$(RESP)/server.tsv
	jq -sr 'map(select(."resp.client"==0)) | group_by(.packet)[] | [.[0].packet,(map(."resp.length")|add),(map(."resp.bulk_bytes")|add),(map(."resp.nulls")|add),(map(."resp.items")|add),(map(."resp.errors")|add)] | @tsv' $(RESP)/events | diff -u $(RESP)/server.tsv -
	timeout 10 $(INSPECT) $(RESP)/redis.pcap --decode resp 16379 --where 'resp.nulls=1 && resp.depth=2' | jq -es 'length==2 and .[0]."resp.number"==9 and .[0]."resp.items"==5 and .[0]."resp.offset"==68'
	timeout 10 $(INSPECT) $(RESP)/redis.pcap --decode resp 16379 --values resp.type | jq -es '.[-2].retained==5 and .[-2].rows==22 and .[-2].packets==4'
	timeout 10 $(INSPECT) $(RESP)/redis.pcap --decode resp 16379 --interval 1 | jq -es '.[-2].events==22 and .[-2].packets==4'
	timeout 10 $(EDITCAP) -F pcap -r $(RESP)/redis.pcap $(RESP)/error.pcap 8
	timeout 10 $(INSPECT) $(RESP)/redis.pcap --decode resp 16379 --capture --where 'resp.error.length>0' | cmp - $(RESP)/error.pcap
	timeout 10 $(EDITCAP) -F pcap -r $(RESP)/redis.pcap $(RESP)/flow.pcap 1-12
	timeout 10 $(INSPECT) $(RESP)/redis.pcap --decode resp 16379 --capture-flows --where 'resp.error.length>0' | cmp - $(RESP)/flow.pcap
	for mode in 0 1; do \
	  awk -v pressure=$$mode -f $(SRC)/joins-packets.awk -f $(SRC)/resp/negative.awk >$(RESP)/case.dump; \
	  timeout 10 $(TEXT2PCAP) -q -F pcap -l 101 -t '%H:%M:%S.%f' $(RESP)/case.dump $(RESP)/case-$$mode.pcap; \
	done
	timeout 10 $(INSPECT) $(RESP)/case-0.pcap --decode resp 16379 | jq -es 'length==2 and .[0]."resp.start_packet"==3 and .[0].packet==5 and (.[-1]|.gap==1 and .partial==1 and .overlap==1 and .invalid==1 and .unsupported==1 and .conflicting_repeats==1 and .duplicate_segments==1 and .reset==2)'
	rc=0; timeout 10 $(INSPECT) $(RESP)/case-1.pcap --decode resp 16379 >$(RESP)/limited 2>/dev/null || rc=$$?; test "$$rc" = 4
	jq -es 'length==1 and .[0].limit==1 and .[0].messages==0' $(RESP)/limited
	@for options in '--decode resp 16379 --capture-exchanges' \
	    '--decode resp 16379 --latency' \
	    '--follow 1 --large --decode resp --latency' \
	    '--decode resp 16379 --where mqtt.msgtype' \
	    '--decode mqtt 16379 --where resp.type' \
	    '--decode resp 16379 --tsv tls.record.length --where resp.type' \
	    '--decode resp 16379 --tsv resp.number,tls.record.length' \
	    '--decode resp 16379 --where resp.type||tls.record.length'; do \
	  rc=0; timeout 10 $(INSPECT) $(RESP)/redis.pcap $$options >/dev/null 2>&1 || rc=$$?; test "$$rc" = 2; \
	done

	# Require a valid entire flow, even when only a valid prefix matches.
	for mode in reordered silent gap conflict partial invalid unsupported limit; do \
	  awk -v mode=$$mode -f $(SRC)/joins-packets.awk -f $(SRC)/resp/reordered.awk >$(RESP)/$$mode.dump; \
	  timeout 10 $(TEXT2PCAP) -q -F pcap -l 101 -t '%H:%M:%S.%f' $(RESP)/$$mode.dump $(RESP)/$$mode.pcap; \
	  rc=0; timeout 10 $(INSPECT) $(RESP)/$$mode.pcap --follow 1 --large --decode resp --tsv resp.start_packet,resp.length --where 'resp.client=1 && flow.first=1' >$(RESP)/output 2>$(RESP)/errors || rc=$$?; \
	  case $$mode in \
	    reordered|silent) test "$$rc" = 0; tail -n+2 $(RESP)/output | cmp - <(printf '3\t4\t14\n'); continue;; \
	    gap|conflict) test "$$rc" = 9;; \
	    limit) test "$$rc" = 4;; \
	    *) test "$$rc" = 20;; \
	  esac; test ! -s $(RESP)/output; test -s $(RESP)/errors; \
	done
	timeout 10 $(INSPECT) $(RESP)/reordered.pcap --follow 1 --large --decode resp | jq -es 'length==3 and .[0].packet==3 and .[1].packet==6 and .[-1].fin==2'

	# A well-framed Redis error is an application message. The preceding
	# malformed argument is the only failing message in this exchange.
	gzip -dc $(SRC)/resp/invalid.pcap.gz >$(RESP)/invalid-bulk.pcap
	timeout 10 $(TSHARK) -n -r $(RESP)/invalid-bulk.pcap -d tcp.port==16379,resp -Y resp.error -T fields -e frame.number -e resp.error | cmp - <(printf '9\tERR Protocol error: invalid bulk length\n')
	timeout 10 $(TSHARK) -n -r $(RESP)/invalid-bulk.pcap -Y 'tcp.dstport==16379 && tcp.len>0' -T fields -e frame.number -e tcp.len | cmp - <(printf '4\t28\n8\t5\n')
	timeout 10 $(INSPECT) $(RESP)/invalid-bulk.pcap --decode resp 16379 --expert --where 'stream.invalid && stream.from_client' | \
	  jq -es 'length==2 and .[0].packet==8 and .[0]."stream.start_in"==4 and .[0]."stream.detail"==14 and .[0].issue=="invalid_framing" and .[-1].commands==1 and .[-1].server_messages==2 and .[-1].findings==1 and (tostring|test("PING|PONG|GET|ERR|bad|resp.type")|not)'
	timeout 10 $(INSPECT) $(RESP)/redis.pcap --decode resp 16379 --expert | jq -es 'length==1 and .[0].kind=="resp_expert_summary" and .[0].findings==0 and .[0].messages==22'
	timeout 10 $(INSPECT) $(RESP)/case-0.pcap --decode resp 16379 --expert --tsv stream.issue,stream.start_in,stream.detail,stream.gap_bytes | \
	  tail -n+2 | cmp - <(printf '9\t12\t8\t0\t\n14\t2\t13\t0\t1\n20\t7\t20\t0\t\n23\t8\t23\t0\t\n27\t5\t\t\t\n')
	rc=0; timeout 10 $(INSPECT) $(RESP)/case-1.pcap --decode resp 16379 --expert >$(RESP)/limit-report 2>/dev/null || rc=$$?; test "$$rc" = 4
	jq -es 'length==2 and .[0]."stream.issue"==9 and .[0]."stream.limit"==1 and .[0]."stream.start_in"==3 and .[-1].limit==1' $(RESP)/limit-report
