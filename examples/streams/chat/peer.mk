# Run from the Network root for replay or the isolated TAP work directory
# for a live Linux peer, TShark comparison, account and serial checks.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
.DEFAULT_GOAL := replay
.PHONY: replay verify

define transcript
	case "$$family" in
	    4) guest=10.0.2.15; peer=10.0.2.2;;
	    6) guest=2001:db8:1::15; peer=2001:db8:1::2;;
	    *) exit 1;;
	esac
	inspect() { timeout 15 "$$tool" "$$capture" "$$@" </dev/null; }
	inspect --tsv frame.number --where \
	    "tcp || (udp && !udp.port=67 && !((ipv$$family.src==$$guest && ipv$$family.dst==$$peer && (udp.src_port=41674 || udp.src_port=41930 || udp.src_port=41931)) || (ipv$$family.src==$$peer && ipv$$family.dst==$$guest && (udp.src_port=53 || udp.src_port=18190 || udp.src_port=18191))))" >"$$out.other"
	test "$$(wc -l <"$$out.other")" = 1
	inspect --tsv udp.src_port,udp.dst_port,udp.length,udp.checksum_status,udp.payload --where 'udp && !udp.port=67' >"$$out.tsv"
	# Alice and Bob may start in either order. Each forwarded line must
	# follow the matching grant's original, including every rejected byte.
	awk -F '\t' '
	    function expect_line(source,destination,hex) {
	        if ($$2!=source || $$3!=destination || ("x" $$6)!=("x" hex)) bad=1
	    }
	    NR==1 {next}
	    $$5!=2 || $$4!=8+length($$6)/2 {bad=1}
	    NR==2 {if ($$2!=41674 || $$3!=53) bad=1; next}
	    NR==3 {if ($$2!=53 || $$3!=41674) bad=1; next}
	    $$2==41930 {
	        expect_line(41930,18190,"68656c6c6f")
	        if (hello) bad=1
	        hello=$$1
	        next
	    }
	    {
	        frame[++step]=$$1
	        if (step==1) expect_line(41931,18191,"6869")
	        if (step==2) expect_line(18191,41931,"580a")
	        if (step==3) expect_line(41931,18191,"3f")
	        if (step==4) expect_line(18191,41931,"3031323334353637383930313233343536373839303132333435363738393031323334")
	        if (step==5) expect_line(41931,18191,"3f")
	        if (step==6) expect_line(18191,41931,"68656c6c6f")
	        if (step==7) expect_line(41931,18191,"6f6b")
	        if (step==8) expect_line(18190,41930,"6f6b")
	    }
	    END {
	        if (bad || !hello || hello>=frame[6] || step!=8) exit 1
	        print hello,frame[6],frame[7],frame[8]
	    }
	' "$$out.tsv" >"$$out.frames"
	echo "PASS: Chat IPv$$family hello and ok forwarded at frames $$(cat "$$out.frames")"
endef

verify:
	@for marker in \
	    'Network supervisor has no device' \
	    'Chat Bob has no device' \
	    'Chat Alice revised denied draft and received ok' \
	    'Chat Bob rejected control suffix and 35-byte line' \
	    'Chat Bob received hello, held unsent draft' \
	    'Chat both grants released after Alice 5/2 and Bob 6/42 bytes' \
	    'Cathedral kernel: initial program stopped: Returned(0)'; do
	    grep -aFq "$$marker" streams.log
	done
	grep -Fxq 'Linux Chat relay matched both guest conversations' streams/peer.log
	family="$$IP_VERSION"
	tool="$$NETWORK/build/inspect/inspect"
	capture=streams.pcap
	out=streams/chat
	$(transcript)
	timeout 15 tshark -r "$$capture" -o udp.check_checksum:TRUE -Y 'udp && !(udp.port == 67)' \
	    -Tfields -e frame.number -e udp.srcport -e udp.dstport -e udp.length -e udp.checksum.status -e udp.payload </dev/null |
	    awk -F '\t' 'BEGIN {OFS="\t"} $$5!=1 {exit 1} {print $$1,$$2,$$3,$$4,2,$$6}' >streams/tshark.tsv
	tail -n +2 "$$out.tsv" | cmp - streams/tshark.tsv
	echo 'PASS: private grants, denial, malformed inbox and exact transcript'

replay:
	@tool=build/inspect/inspect
	for family in 4 6; do
	    capture="examples/streams/chat/ipv$$family.pcap"
	    out="build/chat-$$family"
	    $(transcript)
	done
