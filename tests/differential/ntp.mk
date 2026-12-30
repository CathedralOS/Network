# Offline only. Invoke at the repository root after make inspect.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
.PHONY: compare
INSPECT ?= build/inspect/inspect
TSHARK ?= tshark
EDITCAP ?= editcap
SOURCE := tests/differential/ntp.pcap
SNTP_CAPTURES ?= examples/streams/sntp
compare:
	mkdir -p build/differential
	dir=$$(mktemp -d build/differential/ntp.XXXXXXXX)
	inspect() { timeout 10 "$(INSPECT)" "$$1" --ntp "$${@:2}" </dev/null; }
	# Compare each exact 32.32 word from the raw datagram. Neither
	# floating point conversion nor TShark's calendar era is needed.
	microseconds() {
	    local seconds=$${1%.*} fraction=$${1#*.}
	    test "$${fraction:6}" = 000
	    printf '%s\n' "$$((10#$$seconds * 1000000 + 10#$${fraction:0:6}))"
	}
	for capture in $(SOURCE) $(SNTP_CAPTURES)/{alarm,observed}-{4,6}.pcap; do
	    prefix="$$dir/$$(basename "$$capture")"
	    timeout 10 "$(TSHARK)" -n -r "$$capture" -o udp.check_checksum:TRUE -Y ntp -T fields \
	        -e frame.number -e frame.time_epoch -e ntp.flags.mode -e ntp.flags.li \
	        -e ntp.stratum -e udp.checksum.status -e udp.payload >"$$prefix.frames"
	    test "$$(wc -l <"$$prefix.frames")" = 2
	    {
	        read -r request sent mode leap stratum checksum query
	        test "$$mode:$$leap:$$stratum" = 3:0:0
	        read -r reply received mode leap stratum reply_check response
	    } <"$$prefix.frames"
	    test "$$mode" = 4
	    test "$$checksum" = "$$reply_check"
	    test "$${#query}" = 96
	    test "$${#response}" = 96
	    token=$${query:80:16}
	    test "$${response:48:16}" = "$$token"
	    receive=$${response:64:16}
	    transmit=$${response:80:16}
	    delay=$$(( $$(microseconds "$$received") - $$(microseconds "$$sent") ))
	    case "$$capture" in
	        *alarm-*) test "$$leap:$$stratum" = 3:0; peer=alarm; processing=null;;
	        *) peer=sample; processing=$$(printf '%u' "$$((16#$$transmit - 16#$$receive))");;
	    esac
	    case "$$capture" in
	        $(SOURCE)) test "$$checksum" = 3; expected_checksum=1;;
	        *) test "$$checksum" = 1; expected_checksum=2;;
	    esac
	    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%u\t%u\t%u\t%s\t%s\n' \
	        "$$request" "$$reply" "$$mode" "$$leap" "$$stratum" "$$expected_checksum" "$$peer" "0x$$token" \
	        "0x$$receive" "0x$$transmit" "$$delay" "$$processing" >"$$prefix.expected"
	    inspect "$$capture" >"$$prefix.jsonl"
	    jq -es 'length==2 and .[0].outcome=="query" and .[1].outcome=="matched" and
	        .[0].transmit==.[1].origin and .[0].packet==.[1].request and .[1].packet==.[1].first_reply and
	        .[1].resolution==6 and .[1].pending==0 and .[1].candidates==[.[0].packet] and
	        .[0].udp_checksum_status==.[1].udp_checksum_status' "$$prefix.jsonl" >/dev/null
	    jq -r 'select(.mode==4) | [.request,.packet,.mode,.leap,.stratum,.udp_checksum_status,.peer,
	        .origin,.receive,.transmit,.delta_ticks,(.processing_raw // "null")] | @tsv' "$$prefix.jsonl" >"$$prefix.actual"
	    cmp "$$prefix.expected" "$$prefix.actual"
	    inspect "$$capture" --capture-exchanges --where 'ntp.mode=4' >"$$prefix.selected"
	    inspect "$$capture" --capture-exchanges --where 'ntp.mode=3' | cmp - "$$prefix.selected"
	    timeout 10 "$(INSPECT)" "$$capture" --capture --where 'ntp' </dev/null | cmp - "$$prefix.selected"
	    timeout 10 "$(TSHARK)" -nr "$$prefix.selected" -T fields -e udp.payload >"$$prefix.payloads"
	    printf '%s\n%s\n' "$$query" "$$response" | cmp - "$$prefix.payloads"
	done

	# The reference PCAP contains two 90-byte Ethernet frames, with
	# 16-byte per-record headers. IPv4 UDP checksums are absent.
	test "$$(wc -c <$(SOURCE))" = 236
	head -c130 $(SOURCE) >"$$dir/question"
	tail -c106 $(SOURCE) >"$$dir/answer-record"
	{ head -c24 $(SOURCE); cat "$$dir/answer-record"; } >"$$dir/answer"
	{ cat "$$dir/question"; tail -c212 $(SOURCE); } >"$$dir/ambiguous"
	inspect "$$dir/ambiguous" --where 'ntp.mode=4' | jq -es 'length==1 and .[0].outcome=="ambiguous" and
	    .[0].request==0 and .[0].pending==2 and .[0].candidates==[1,2] and .[0].delta_ticks==null' >/dev/null
	cat $(SOURCE) "$$dir/answer-record" "$$dir/answer-record" >"$$dir/duplicates"
	printf '\001' | dd of="$$dir/duplicates" bs=1 seek=447 conv=notrunc status=none
	inspect "$$dir/duplicates" | jq -es 'length==4 and .[2].outcome=="duplicate" and .[3].outcome=="conflict" and
	    all(.[2:][]; .first_reply==2 and .request==1 and .delta_ticks==null)' >/dev/null
	cp $(SOURCE) "$$dir/rate"
	printf '\000' | dd of="$$dir/rate" bs=1 seek=189 conv=notrunc status=none
	printf 'RATE' | dd of="$$dir/rate" bs=1 seek=200 conv=notrunc status=none
	inspect "$$dir/rate" | jq -es 'length==2 and .[1].peer=="kiss" and .[1].kiss_code=="RATE" and .[1].processing_raw==null' >/dev/null
	cp $(SOURCE) "$$dir/wrong-origin"
	printf '\001' | dd of="$$dir/wrong-origin" bs=1 seek=219 conv=notrunc status=none
	inspect "$$dir/wrong-origin" | jq -es 'length==2 and .[1].outcome=="unmatched" and .[1].pending==1' >/dev/null
	cp $(SOURCE) "$$dir/late"
	printf '\037\000\000\000\002' | dd of="$$dir/late" bs=1 seek=130 conv=notrunc status=none
	inspect "$$dir/late" | jq -es 'length==2 and .[1].outcome=="unmatched" and .[1].expired==[1]' >/dev/null
	cp $(SOURCE) "$$dir/backward"
	printf '\000' | dd of="$$dir/backward" bs=1 seek=130 conv=notrunc status=none
	inspect "$$dir/backward" | jq -es 'length==2 and .[1].outcome=="matched" and .[1].backward and .[1].delta_ticks==null' >/dev/null
	timeout 10 "$(EDITCAP)" -F pcapng -s 83 $(SOURCE) "$$dir/short"
	inspect "$$dir/short" | jq -es 'length==2 and all(.[]; .outcome=="incomplete" and .history_lost and
	    .captured==41 and .declared==48 and (has("origin")|not))' >/dev/null
	for part in question answer; do timeout 10 "$(EDITCAP)" -F pcapng "$$dir/$$part" "$$dir/$$part.pcapng"; done
	cat "$$dir/question.pcapng" "$$dir/answer.pcapng" >"$$dir/sections"
	inspect "$$dir/sections" | jq -es 'length==2 and .[0].section!=.[1].section and .[1].outcome=="unmatched" and .[1].pending==0' >/dev/null
	# Selection may pick the earliest request, or only the first
	# response, before evidence against a unique pair arrives.
	refuse() {
	    local expected="$$1" capture="$$2" status=0
	    shift 2
	    inspect "$$capture" --capture-exchanges "$$@" >"$$dir/refused" 2>"$$dir/diagnostic" || status=$$?
	    test "$$status" = "$$expected"
	    test ! -s "$$dir/refused"
	    grep -Fq NTP "$$dir/diagnostic"
	}
	for sample in ambiguous duplicates question answer short sections wrong-origin late; do
	    refuse 19 "$$dir/$$sample"
	done
	refuse 19 "$$dir/duplicates" --where 'frame.number=1'
	refuse 19 "$$dir/duplicates" --where 'frame.number=2'
	refuse 19 "$$dir/ambiguous" --where 'frame.number=1'
	inspect "$$dir/rate" --capture-exchanges | cmp - "$$dir/rate"
	inspect "$$dir/backward" --capture-exchanges | cmp - "$$dir/backward"
	# Explicitly preserve an observed checksum mismatch in passive output.
	cp $(SOURCE) "$$dir/checksum"
	printf '\001' | dd of="$$dir/checksum" bs=1 seek=187 conv=notrunc status=none
	inspect "$$dir/checksum" | jq -es 'length==2 and .[1].udp_checksum_status==3' >/dev/null
	inspect "$$dir/checksum" --capture-exchanges | cmp - "$$dir/checksum"
	# An earlier unrelated unmatched reply can remain outside the selection.
	{ cat "$$dir/answer"; tail -c212 $(SOURCE); } >"$$dir/unrelated"
	inspect "$$dir/unrelated" --capture-exchanges --where 'ntp.mode=3' | cmp - $(SOURCE)
	refuse 19 "$$dir/unrelated"
	# Fill a clock with 16 outstanding requests then force eviction.
	{ head -c24 $(SOURCE); for packet in {1..17}; do tail -c106 "$$dir/question"; done; } >"$$dir/full"
	refuse 4 "$$dir/full"
	# At expiry an unanswered request keeps its own unresolved
	# selection, even after the new query takes its slot.
	cp $(SOURCE) "$$dir/fresh"
	printf '\037' | dd of="$$dir/fresh" bs=1 seek=24 conv=notrunc status=none
	printf '\040' | dd of="$$dir/fresh" bs=1 seek=130 conv=notrunc status=none
	{ cat "$$dir/question"; tail -c212 "$$dir/fresh"; } >"$$dir/slot"
	refuse 19 "$$dir/slot" --where 'frame.number=1'
	inspect "$$dir/slot" --capture-exchanges --where 'frame.number=3' | cmp - "$$dir/fresh"
	# Two queries, the second at t=2. An ambiguous response at t=2
	# disputes the later surviving candidate despite a unique hit at t=31.
	cp "$$dir/ambiguous" "$$dir/disputed"
	printf '\002' | dd of="$$dir/disputed" bs=1 seek=130 conv=notrunc status=none
	tail -c106 "$$dir/late" >>"$$dir/disputed"
	inspect "$$dir/disputed" | jq -es 'length==4 and .[2].outcome=="ambiguous" and .[3].outcome=="matched" and .[3].request==2' >/dev/null
	refuse 19 "$$dir/disputed" --where 'frame.number=4'
	printf 'NTP captures and derived rows in %s\n' "$$dir"
