# No live services are needed for replay. The live target additionally
# checks the Linux sockets, dnsmasq, guest grants and every TShark row.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
.DEFAULT_GOAL := replay
.PHONY: verify replay

define check_datagrams
	case "$$family" in
	    4) guest=10.0.2.15; peer=10.0.2.2; other=10.0.2.9;;
	    6) guest=2001:db8:1::15; peer=2001:db8:1::2; other=2001:db8:1::9;;
	    *) exit 1;;
	esac
	inspect() { timeout 15 "$$tool" "$$capture" "$$@" </dev/null; }
	inspect --tsv frame.number --where \
	    "tcp || (udp && !udp.port=67 && !((ipv$$family.src==$$guest && ipv$$family.dst==$$peer && (udp.src_port=41674 || udp.src_port=41920 || udp.src_port=41921 || udp.src_port=41922)) || (ipv$$family.src==$$peer && ipv$$family.dst==$$guest && (udp.src_port=53 || udp.src_port=18186 || udp.src_port=18187))))" >"$$out.other"
	test "$$(wc -l <"$$out.other")" = 2
	inspect --tsv frame.number --where "ipv$$family.src==$$other && ipv$$family.dst==$$guest && udp.src_port=18186 && udp.dst_port=41920" >"$$out.foreign"
	cmp "$$out.other" "$$out.foreign"
	foreign=$$(tail -n1 "$$out.foreign" | cut -f1)
	inspect --tsv dns.id,dns.qtype,dns.answer.a,dns.answer.aaaa.high,dns.answer.aaaa.low,dns.answer.ttl --where \
	    '(udp.port=41674 && dns.qname=omega.invalid) || (udp.port=41922 && dns.qname=catalog.invalid)' >"$$out.dns"
	inspect --tsv udp.src_port,udp.dst_port,udp.length,udp.checksum_status,udp.payload --where 'udp && !udp.port=67' >"$$out.tsv"
	awk -F '\t' -v family="$$family" -v foreign="$$foreign" '
	    function message(source,destination,hex) {
	        if ($$2!=source || $$3!=destination || ("x" $$6)!=("x" hex)) bad=1
	    }
	    function dns(source,destination,record,size) {
	        if ($$2!=source || $$3!=destination || $$1!=frame[record] || $$4!=size) bad=1
	    }
	    BEGIN {
	        for (position=0;position<1186;position++) zeros=zeros "00"
	    }
	    FNR==1 {next}
	    NR==FNR {
	        frame[++records]=$$1
	        if (records%2 && ($$4!="" || $$5!="" || $$6!="" || $$7!="")) bad=1
	        if (!(records%2) && $$7!=60) bad=1
	        if (records==1) bootstrap=$$2
	        if (records<=2 && ($$2!=bootstrap || $$3!=(family==4 ? 1 : 28))) bad=1
	        if (records==2 && (family==4 ? $$4!=167772674 : $$5!="2306139568115613696" || $$6!=2)) bad=1
	        if (records>=3 && records<=4 && ($$2!=14353 || $$3!=1)) bad=1
	        if (records==4 && $$4!=3221226077) bad=1
	        if (records>=5 && ($$2!=14354 || $$3!=28)) bad=1
	        if (records==6 && ($$5!="2306139568115548160" || $$6!=147)) bad=1
	        next
	    }
	    {
	        if ($$5!=2 || $$4!=8+length($$6)/2) bad=1
	        packet[++messages]=$$1
	        if (messages==1) dns(41674,53,1,39)
	        if (messages==2) dns(53,41674,2,family==4 ? 55 : 67)
	        if (messages==3) message(41920,18186,"")
	        if (messages==4) message(18187,41920,"77726f6e67")
	        if (messages==5) {
	            message(18186,41920,"6f74686572")
	            if ($$1!=foreign) bad=1
	        }
	        if (messages==6) message(18186,41920,"")
	        if (messages==7) message(18186,41920,"6578747261")
	        if (messages==8) dns(41922,53,3,41)
	        if (messages==9) dns(53,41922,4,57)
	        if (messages==10) dns(41922,53,5,41)
	        if (messages==11) dns(53,41922,6,69)
	        if (messages==12) message(41920,18186,"72656164")
	        if (messages==13) message(18186,41920,"7061796c6f6164")
	        if (messages==14) message(41920,18186,"746f6f2d626967")
	        if (messages==15) message(18186,41920,zeros "000000")
	        if (messages==16) message(41920,18186,zeros "0000")
	        if (messages==17) message(18186,41920,"01" zeros "ff")
	        if (messages==18) message(41921,18186,"6e6577")
	        if (messages==19) message(18186,41920,"6c617465")
	        if (messages==20) message(18186,41921,"6672657368")
	    }
	    END {
	        if (bad || records!=6 || messages!=20) exit 1
	        print packet[3],packet[4],packet[5],packet[6],packet[7],packet[9],packet[11],packet[15],packet[17],packet[19],packet[20]
	    }
	' "$$out.dns" "$$out.tsv" >"$$out.frames"
	echo "PASS: IPv$$family connected UDP $$(cat "$$out.frames")"
endef

verify:
	@for marker in \
	    'Network supervisor has no device' \
	    'Network reader has no device' \
	    'Network UDP three closes, one overflow and one oversized packet released' \
	    'Network DNS completed beside an unread empty UDP message' \
	    'Network catalog.invalid A and AAAA matched on one UDP grant' \
	    'Network empty UDP message consumed exactly once' \
	    'Network full UDP page delivered after oversize refusal' \
	    'Network connected UDP sizes, source and replacement verified' \
	    'Cathedral kernel: initial program stopped: Returned(0)'; do
	    grep -aFq "$$marker" streams.log
	done
	grep -Fxq 'Linux UDP peer matched all five messages' streams/peer.log
	grep -Fq 'config catalog.invalid is 192.0.2.93' streams-dns.log
	grep -Fq 'config catalog.invalid is 2001:db8::93' streams-dns.log
	family="$$IP_VERSION"
	tool="$$NETWORK/build/inspect/inspect"
	capture=streams.pcap
	out=streams/messages
	$(check_datagrams)
	timeout 15 tshark -r "$$capture" -o udp.check_checksum:TRUE -Y 'udp && !(udp.port == 67)' \
	    -Tfields -e frame.number -e udp.srcport -e udp.dstport -e udp.length -e udp.checksum.status -e udp.payload </dev/null |
	    awk -F '\t' 'BEGIN {OFS="\t"} $$5!=1 {exit 1} {print $$1,$$2,$$3,$$4,2,$$6}' >streams/tshark.tsv
	tail -n +2 "$$out.tsv" | cmp - streams/tshark.tsv
	echo 'PASS: two UDP workers, pinned source, empty datagram, bounded queues and replacement'

replay:
	@tool=build/inspect/inspect
	for family in 4 6; do
	    capture="examples/streams/datagrams/ipv$$family.pcap"
	    out="build/datagrams-$$family"
	    $(check_datagrams)
	done
