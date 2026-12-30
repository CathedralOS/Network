# Run replay at the repository root. Live verification runs from the
# boot directory after the Linux peers have exited.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
.PHONY: replay verify replay-probes replay-gateway
NETWORK ?= $(CURDIR)
LOOKUP := $(NETWORK)/examples/resources/dns
GATEWAY := $(NETWORK)/examples/resources/gateway
include $(GATEWAY)/check.mk

# The first TCP flow carries no application bytes. The second carries
# the five-byte approved prefix. Both terminate with a reset.
define denied_writes
	for marker in 'Network denied both DNS sends before delivery' 'Network denied both HTTP writes before delivery' \
	    'Network denied both suffixes after five accepted bytes' 'Network application observed six denied writes'; do
	    test "$$(grep -acF "$$marker" probes.log)" = 1
	done
	if grep -aqF 'HTTP grant' probes.log; then exit 1; fi
	test -f probes/live
	test ! -s probes/live
	test "$$(grep -c 'Connection reset by peer' probes/peer.log)" = 2
	test -f probes/41934.bytes
	test ! -s probes/41934.bytes
	printf 'GET /' | cmp - probes/41935.bytes
	test "$$(grep -c 'query\[.*\] omega.invalid from' probes-dns.log)" = 1
	if grep -q 'xmega.invalid' probes-dns.log; then exit 1; fi
	echo 'PASS: denied probes delivered zero and five application bytes'
endef

define check_dispatch
	case "$$family" in
	    4) guest=10.0.2.15; peer=10.0.2.2;;
	    6) guest=2001:db8:1::15; peer=2001:db8:1::2;;
	    *) exit 1;;
	esac
	profile="$$mode"
	case "$$mode" in
	    trusted|untrusted|wrongname|outdated|nogrant) status=; profile=direct;;
	    direct|expire|alias|probes) status=;;
	    fallback|alternate) status=answered;;
	    truncated) status=tcp_truncated;;
	    wrongid) status=unpaired_udp;;
	    *) exit 1;;
	esac
	inspect() {
	    timeout 15 "$(NETWORK)/build/inspect/inspect" "$$capture" "$$@" </dev/null
	}
	inspect --tsv frame.number --where \
	    "((udp.dst_port=53 || tcp.dst_port=53 || tcp.dst_port=18184) && !(ipv$$family.src==$$guest && ipv$$family.dst==$$peer)) || ((udp.src_port=53 || tcp.src_port=53 || tcp.src_port=18184) && !(ipv$$family.src==$$peer && ipv$$family.dst==$$guest))" >"$$out.other"
	test "$$(wc -l <"$$out.other")" = 1
	inspect --tsv udp.src_port,udp.dst_port,udp.checksum_status,udp.payload,tcp.src_port,tcp.dst_port,tcp.checksum_status,tcp.flags,tcp.payload,tcp.seq,tcp.ack --where '(udp && !(udp.port=67)) || tcp' >"$$out.tsv"
	awk -v family="$$family" -v mode="$$profile" -v probe_frames="$$out.probes" -f "$(LOOKUP)/service.awk" "$$out.tsv" >"$$out.frames"
	read -r query reply syn answer reset http <"$$out.frames"
	inspect --dns --fallback >"$$out.fallback"
	if test -n "$$status"; then
	    test "$$(wc -l <"$$out.fallback")" = 2
	    grep -F '"status":"'"$$status"'"' "$$out.fallback" | grep -Fq '"packet":'"$$reply"','
	    if test "$$syn" != 0; then
	        grep -F '"udp.request":'"$$query"',' "$$out.fallback" | grep -Fq '"tcp.response":'"$$answer"','
	    fi
	else
	    test "$$(wc -l <"$$out.fallback")" = 1
	    grep -Fq '"truncated":0,"selected":0' "$$out.fallback"
	fi
	if test "$$http" != 0; then
	    inspect --follow "$$http" --raw-a >"$$out.request"
	    printf 'GET /asset HTTP/1.1\r\nHost: omega.invalid:18184\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n' | cmp - "$$out.request"
	    if test "$$profile" != "$$mode"; then
	        $(gateway_bytes)
	    else
	        inspect --follow "$$http" --object 1 >"$$out.body"
	        printf 'resource%.0s' {1..1024} | cmp - "$$out.body"
	    fi
	fi
	echo "PASS: dispatch IPv$$family $$mode $$(cat "$$out.frames")"
endef

replay:
	@for family in 4 6; do
	    for mode in direct fallback alternate alias expire wrongid truncated; do
	        out="build/dispatch-$$mode-$$family"
	        capture="$$out.pcap"
	        gzip -cd "$(LOOKUP)/dispatch/$$mode-$$family.pcap.gz" >"$$capture"
	        $(check_dispatch)
	    done
	done

	# A real repeated PSH+FIN preceded the guest ACK. Only an exact
	# repeat of the final DNS segment may pass the application checker.
	mode=truncated
	family=6
	out=build/dispatch-repeated-6
	capture="$$out.pcap"
	gzip -cd "$(LOOKUP)/dispatch/repeated-6.pcap.gz" >"$$capture"
	$(check_dispatch)
	grep -Fq '"duplicate_segments":1' "$$out.fallback"
	grep -Fq '"verified_repeat_bytes":27' "$$out.fallback"
	test "$$answer" = 24
	for field in 9 10 11 12; do
	    awk -F '\t' -v field="$$field" 'BEGIN {OFS="\t"}
	        $$1==25 {
	            if (field==10) $$10="01" substr($$10,3)
	            else $$field=$$field-1
	        }
	        {print}' "$$out.tsv" >"$$out.changed"
	    if awk -v family=6 -v mode=truncated -f "$(LOOKUP)/service.awk" "$$out.changed"; then
	        echo "Accepted a changed retransmission field $$field" >&2
	        exit 1
	    fi
	done

replay-probes:
	@for family in 4 6; do
	    mode=probes
	    out="build/dispatch-probes-$$family"
	    capture="$$out.pcap"
	    gzip -cd "$(LOOKUP)/dispatch/probes-$$family.pcap.gz" >"$$capture"
	    $(check_dispatch)
	done

replay-gateway:
	@for family in 4 6; do
	    for mode in $(ORIGIN_MODES); do
	        out="build/gateway-$$mode-$$family"
	        capture="$$out.pcap"
	        gzip -cd "$(GATEWAY)/$$mode-$$family.pcap.gz" >"$$capture"
	        $(check_dispatch)
	    done
	done

verify:
	@mode="$$MODE"
	family="$$IP_VERSION"
	capture="$$mode.pcap"
	out="$$mode/dispatch"
	$(check_dispatch)
	timeout 15 tshark -nr "$$capture" -o udp.check_checksum:TRUE -o tcp.check_checksum:TRUE -Y '(udp && !(udp.port == 67)) || tcp' \
	    -Tfields -e frame.number -e udp.srcport -e udp.dstport -e udp.checksum.status -e udp.payload -e tcp.srcport -e tcp.dstport \
	    -e tcp.checksum.status -e tcp.flags -e tcp.payload -e tcp.seq_raw -e tcp.ack_raw </dev/null |
	    awk -F '\t' 'function flags(hex,    number,offset,digit) {
	            if (substr(hex,1,2)!="0x") exit 1
	            for (offset=3;offset<=length(hex);offset++) {
	                digit=index("0123456789abcdef",tolower(substr(hex,offset,1)))-1
	                if (digit<0) exit 1
	                number=number*16+digit
	            }
	            return number
	        }
	        BEGIN {OFS="\t"}
	        $$2!="" {if ($$4!=1) exit 1; $$4=2}
	        $$6!="" {if ($$8!=1) exit 1; $$8=2; $$9=flags($$9)}
	        {print}' >"$$out.tshark"
	tail -n +2 "$$out.tsv" | cmp - "$$out.tshark"
	if test "$$profile" != "$$mode"; then
	    $(check_gateway)
	    exit 0
	fi
	for marker in 'Network supervisor has no device' 'Network provider released one DNS UDP grant' \
	    'Network service channel retired' 'Cathedral network: verified' 'Cathedral kernel: initial program stopped: Returned(0)'; do
	    test "$$(grep -acF "$$marker" "$$mode.log")" = 1
	done
	for marker in 'Network application retrying matched TC over TCP' 'Network provider admitted DNS TCP after matched TC' \
	    'Network provider released one DNS TCP grant'; do
	    if test "$$syn" = 0; then
	        if grep -aqF "$$marker" "$$mode.log"; then exit 1; fi
	    else test "$$(grep -acF "$$marker" "$$mode.log")" = 1
	    fi
	done
	if test "$$mode" = probes; then
	    $(denied_writes)
	elif test "$$http" != 0; then
	    grep -aqF 'Network application verified 8192 HTTP body bytes' "$$mode.log"
	    grep -aqF 'Network provider released one HTTP grant' "$$mode.log"
	    if grep -aq 'refused' "$$mode.log"; then exit 1; fi
	    printf '%s\n' '41932|1|GET /asset HTTP/1.1|omega.invalid:18184|200|8192|identity|close' | cmp - "$$mode/access.log"
	else
	    grep -aqF 'Network application refused HTTP before OPEN' "$$mode.log"
	    if test "$$mode" = expire; then
	        grep -aqF 'Network provider refused expired address before grant' "$$mode.log"
	    else grep -aqF 'Network provider refused DNS before grant' "$$mode.log"
	    fi
	    if grep -aqF 'HTTP grant' "$$mode.log"; then exit 1; fi
	    test -f "$$mode/access.log"
	    test ! -s "$$mode/access.log"
	fi
