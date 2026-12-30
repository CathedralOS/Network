# Two native git:// protocol v2 conversations with synthetic content.
.PHONY: git-lines
compare: git-lines
GIT_LINES := $(D)/git
git-lines:
	mkdir -p $(GIT_LINES)
	gzip -dc $(SRC)/git/v2.pcap.gz >$(GIT_LINES)/v2.pcap
	timeout 10 $(TSHARK) -n -r $(GIT_LINES)/v2.pcap -Y '!(ip.src==127.0.0.1 && ip.dst==127.0.0.1 && tcp.port==19418)' -T fields -e frame.number >$(GIT_LINES)/unexpected
	test ! -s $(GIT_LINES)/unexpected
	ulimit -s 3072; timeout 10 $(INSPECT) $(GIT_LINES)/v2.pcap --decode git 19418 >$(GIT_LINES)/events
	jq -es 'length==61 and .[-1].kind=="git_summary" and .[-1].client_lines==34 and .[-1].server_lines==26 and .[-1].fin==4 and .[0]."git.start_packet"==4 and .[0].packet==6 and .[0]."git.service"==1 and .[0]."git.wire_length"==65 and .[1]."git.version"==2 and (tostring | test("fixture|2[.]56|refs/|f96818a|127[.]0") | not)' $(GIT_LINES)/events
	# Compare each complete replay to the original capture-wide rows.
	ulimit -s 4096; for first in 1 41; do \
	  timeout 10 $(INSPECT) $(GIT_LINES)/v2.pcap --follow $$first --large --decode git >$(GIT_LINES)/flow-$$first; \
	  jq -es '.[-1].fin==2 and .[-1].lines==(length-1)' $(GIT_LINES)/flow-$$first; \
	  jq -c --argjson first "$$first" 'select(."flow.first"==$$first)' $(GIT_LINES)/events | diff -u <(head -n-1 $(GIT_LINES)/flow-$$first) -; \
	done
	timeout 10 $(INSPECT) $(GIT_LINES)/v2.pcap --follow 41 --large --decode git --tsv git.sideband_length --where 'git.sideband_control_code=1 && tcp.stream=1' | tail -n+2 | cmp - <(printf '80\t165\n80\t1\n')
	# Compare all 60 data and control lines. Group by the TCP frame
	# carrying the final byte to account for split and coalesced lines.
	timeout 10 $(TSHARK) -n -r $(GIT_LINES)/v2.pcap -d tcp.port==19418,git -Y 'git.length || git.packet_type' -T fields -e frame.number -e tcp.stream -e git.length -e git.packet_type -e git.sideband_control_code | \
	  awk -f $(SRC)/git/columns.awk >$(GIT_LINES)/reference.tsv
	jq -sr 'def values(key): [ .[] | .[key] // empty ] | join(","); map(select(.kind=="git")) | group_by(.packet)[] | [.[0].packet,.[0]."tcp.stream",values("git.length"),values("git.packet_type"),values("git.sideband_control_code")] | @tsv' $(GIT_LINES)/events | diff -u $(GIT_LINES)/reference.tsv -
	timeout 10 $(INSPECT) $(GIT_LINES)/v2.pcap --decode git 19418 --tsv tcp.stream,git.command --where 'git.command' | tail -n+2 | cmp - <(printf '32\t0\t1\n72\t1\t1\n77\t1\t2\n')
	timeout 10 $(INSPECT) $(GIT_LINES)/v2.pcap --decode git 19418 --where 'git.sideband_control_code=1 && git.wire_length==git.length' | jq -es 'length==3 and .[0]."git.sideband_length"==165 and .[1]."git.sideband_length"==1 and .[1].packet==80 and .[-1].selected==2'
	timeout 10 $(INSPECT) $(GIT_LINES)/v2.pcap --decode git 19418 --values git.packet_type | jq -es 'map(select(.kind=="field_value" and .value=="1"))[0].rows==3'
	timeout 10 $(EDITCAP) -F pcap -r $(GIT_LINES)/v2.pcap $(GIT_LINES)/selected.pcap 41-84
	timeout 10 $(INSPECT) $(GIT_LINES)/v2.pcap --decode git 19418 --capture-flows --where 'git.packfile' | cmp - $(GIT_LINES)/selected.pcap
	# The numeric Git profile overlaps TLS bits. Refuse all mixtures
	# before any TSV header, filtered row or selected packet is emitted.
	@for options in '--tsv resp.number --where tls.record.length' '--tsv git.length,resp.type' '--where tls.record.length' '--where resp.type||tls.record.length' '--capture --where resp.client'; do \
	  rc=0; timeout 10 $(INSPECT) $(GIT_LINES)/v2.pcap --decode git 19418 $$options >$(GIT_LINES)/refused 2>/dev/null || rc=$$?; \
	  test "$$rc" = 2; test ! -s $(GIT_LINES)/refused; \
	done
	@for arguments in 'git --tsv git.offset,resp.type' 'git --tsv git.offset --where tls.record.length' 'git --capture --where git.version'; do \
	  rc=0; timeout 10 $(INSPECT) $(GIT_LINES)/v2.pcap --follow 41 --large --decode $$arguments >$(GIT_LINES)/refused 2>/dev/null || rc=$$?; \
	  test "$$rc" = 2; test ! -s $(GIT_LINES)/refused; \
	done
	rc=0; timeout 10 $(INSPECT) $(GIT_LINES)/v2.pcap --follow 1 --large --decode resp --tsv resp.length >$(GIT_LINES)/refused 2>/dev/null || rc=$$?; test "$$rc" = 20 && test ! -s $(GIT_LINES)/refused

	timeout 10 $(INSPECT) $(GIT_LINES)/v2.pcap --decode git 19418 --expert | jq -es 'length==1 and .[0].kind=="git_expert_summary" and .[0].findings==0 and .[0].lines==60'
	LC_ALL=C awk -f $(SRC)/stream-records.awk -f $(SRC)/git/issues.awk >$(GIT_LINES)/errors.pcap
	timeout 10 $(INSPECT) $(GIT_LINES)/errors.pcap --decode git 38080 --expert --tsv stream.issue,stream.start_in,stream.detail --where 'stream.terminal && stream.from_client=0' | \
	  tail -n+2 | cmp - <(printf '4\t7\t3\t14\n8\t10\t7\t18\n11\t10\t11\t14\n14\t8\t14\t0\n')
	timeout 10 $(INSPECT) $(GIT_LINES)/errors.pcap --decode git 38080 --expert --values stream.issue --where stream.partial | \
	  jq -es '.[0].value=="10" and .[0].rows==2 and .[-1].findings==4 and .[-1].selected==2 and .[-1].partial==3'
	@for options in '--expert --where git.client' '--expert --tsv tls.record.length' '--where stream.issue' '--expert --where resp.type||stream.partial'; do \
	  rc=0; timeout 10 $(INSPECT) $(GIT_LINES)/v2.pcap --decode git 19418 $$options >$(GIT_LINES)/refused 2>/dev/null || rc=$$?; \
	  test "$$rc" = 2; test ! -s $(GIT_LINES)/refused; \
	done
