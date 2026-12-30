SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
.DEFAULT_GOAL := replay
.PHONY: prepare verify replay replay-dns replay-renewal inspect-capture view-dns
NETWORK ?= $(CURDIR)
include $(NETWORK)/examples/resources/dns/capture.mk
include $(NETWORK)/examples/resources/dns/renewal.mk

prepare:
	@mkdir site
	if test "$$MODE" = reader-altered; then
	    { printf 'resource%.0s' {1..1023}; printf 'resourcX'; } >site/asset
	else printf 'resource%.0s' {1..1024} >site/asset
	fi
	printf 'http://omega.invalid:18184/theme.css' >site/manifest
	printf 'body { color: blue }' >site/theme.css
	printf '<svg><title>blue</title></svg>' >site/badge.svg
	if test "$$MODE" = encoded; then : >site/encoded; fi
	if test "$$MODE" = resources && test "$${DELAY_MANIFEST:-0}" = 1; then : >site/delayed; fi

# The two modes differ after the first manifest. A cancelled broker
# flow has no FIN, so only its observed prefix is available to inspect.
define check_capture
	case "$$family" in
	    4) guest=10.0.2.15; peer=10.0.2.2;;
	    6) guest=2001:db8:1::15; peer=2001:db8:1::2;;
	    *) exit 1;;
	esac
	inspect() {
	    timeout 10 "$$tool" "$$capture" "$$@" </dev/null
	}
	request() {
	    printf 'GET %s HTTP/1.1\r\nHost: omega.invalid:18184\r\nAccept-Encoding: identity\r\n' "$$1"
	    if test "$$2" = close; then printf 'Connection: close\r\n'; fi
	    printf '\r\n'
	}
	hex() { od -An -tx1 -v | tr -d ' \n'; }
	web=tcp
	if test "$${DNS_TTL:-0}" = 1; then
	    $(check_renewal)
	    web=''
	    if test "$$mode" != alias; then web='tcp && (tcp.port=41910 || tcp.port=41911)'; fi
	elif test "$${DNS_TCP:-0}" = 1 && test "$$mode" != encoded; then
	    $(check_dns_tcp)
	    web=''
	    if test "$$mode" = resources; then web='tcp && !(tcp.src_port=53 || tcp.dst_port=53)'; fi
	else
	    $(check_udp)
	fi
	if test -n "$$web"; then
	    $(check_http)
	fi
endef

define check_udp
	inspect --tsv dns.id,dns.answer.a,dns.answer.aaaa.high,dns.answer.aaaa.low,udp.checksum_status --where 'dns.qname=omega.invalid' >"$$out.dns"
	awk -F '\t' -v family="$$family" '
	    NR==2 {question=$$2; if ($$6!=2 || $$3!="" || $$4!="" || $$5!="") bad=1}
	    NR==3 {if ($$6!=2 || $$2!=question || (family==4 ? $$3!=167772674 : $$4!="2306139568115613696" || $$5!=2)) bad=1}
	    END {exit bad || NR!=3}
	' "$$out.dns"
endef

define check_http
	inspect --tsv tcp.src_port,tcp.dst_port,tcp.flags,tcp.seq,tcp.ack,tcp.checksum_status,tcp.payload,tcp.checksum,tcp.header_length,tcp.window,tcp.options.mss,tcp.options.sack_permitted --where "$$web" >"$$out.tcp"
	inspect --tsv tcp.src_port --where \
	    "tcp && !((ipv$$family.src==$$guest && ipv$$family.dst==$$peer) || (ipv$$family.src==$$peer && ipv$$family.dst==$$guest))" >"$$out.other"
	test "$$(wc -l <"$$out.other")" = 1
	awk -F '\t' -v retries="$$out.retries" -v mode="$$mode" -v manifest="$$(request /manifest keep | hex)" \
	    -v body="$$(printf 'http://omega.invalid:18184/theme.css' | hex)" \
	    -v encoding="$$(printf '\r\nContent-Encoding: gzip\r\n' | hex)" '
	    NR==1 {next}
	    {
	        client=$$2==18184 ? $$3 : $$2
	        outgoing=$$2==client
	        if ($$7!=2 || int($$4/4)%2 || (client!=41910 && client!=41911) || (outgoing ? $$3 : $$2)!=18184) bad=1
	        bytes=length($$8)/2
	        if ($$4==2) {
	            if (!outgoing || syn[client] || bytes || $$6!=0) bad=1
	            expected[client]=($$5+1)%4294967296
	            syn[client]=$$1
	            next
	        }
	        if ($$4==18) {
	            # A busy receive queue can delay the guest ACK. Keep the
	            # first server ISN. Before any further progress only a
	            # matching checksum, window, options and sequence can repeat.
	            signature=substr($$0,length($$1)+1)
	            if (outgoing || !syn[client] || advanced[client] || bytes || $$6!=expected[client]) bad=1
	            if (accepted[client]) {
	                if (answer[client]!=signature) bad=1
	                repeated[client]++
	                next
	            }
	            answer[client]=signature
	            accepted[client]=$$1
	            start[client]=($$5+1)%4294967296
	            next
	        }
	        advanced[client]=1
	        if (!accepted[client] || (outgoing && bytes>32)) bad=1
	        if (bytes && !outgoing && !response[client]) response[client]=$$1
	        if ($$4%2) {
	            if (outgoing) {
	                if (!ended[client]) bad=1
	                fin[client]=$$1
	                ack[client]=($$5+bytes+1)%4294967296
	            } else ended[client]=$$1
	        }
	        if (!outgoing && $$4==16 && fin[client] && $$6==ack[client]) closed[client]=$$1
	        if (client==41911 && mode=="encoded") {
	            if (outgoing && bytes) {
	                if ($$5!=1140850689+length(sent)/2) bad=1
	                sent=sent $$8
	            } else if (bytes) {
	                if ($$5!=(start[client]+length(reply)/2)%4294967296 || $$6!=1140850769) bad=1
	                reply=reply $$8
	            }
	        }
	    }
	    END {
	        if (!closed[41910] || !response[41910] || !response[41911] || !(syn[41911]<closed[41910] && syn[41910]<response[41911])) bad=1
	        if (mode=="encoded") {
	            if (fin[41911] || ended[41911] || sent!=manifest || !index(reply,encoding) || substr(reply,length(reply)-length(body)+1)!=body) bad=1
	        } else if (!closed[41911]) bad=1
	        if (!bad) {
	            print syn[41910],syn[41911]
	            print repeated[41910]+0,repeated[41911]+0 >retries
	        }
	        exit bad
	    }' "$$out.tcp" >"$$out.syn"
	read -r asset page <"$$out.syn"
	inspect --follow "$$asset" --raw-a >"$$out.asset"
	request /asset close | cmp - "$$out.asset"
	inspect --follow "$$asset" --object 1 >"$$out.body"
	if test "$$mode" = reader-altered; then
	    { printf 'resource%.0s' {1..1023}; printf 'resourcX'; } | cmp - "$$out.body"
	else printf 'resource%.0s' {1..1024} | cmp - "$$out.body"
	fi
	if test "$$mode" != encoded; then
	    inspect --follow "$$page" --raw-a >"$$out.gets"
	    { request /manifest keep; request /theme.css keep; request '/badge.svg?theme=blue' close; } | cmp - "$$out.gets"
	    inspect --follow "$$page" --full --http >"$$out.http"
	    test "$$(grep -c '"status_code":200,' "$$out.http")" = 3
	    test "$$(grep -c '"items":3,"boundary":"fin","status":"fin"' "$$out.http")" = 2
	    inspect --follow "$$page" --object 1 >"$$out.manifest"
	    printf 'http://omega.invalid:18184/theme.css' | cmp - "$$out.manifest"
	    inspect --follow "$$page" --object 2 >"$$out.theme"
	    printf 'body { color: blue }' | cmp - "$$out.theme"
	    inspect --follow "$$page" --object 3 >"$$out.badge"
	    printf '<svg><title>blue</title></svg>' | cmp - "$$out.badge"
	else
	    status=0
	    inspect --follow "$$page" --object 1 >"$$out.manifest" 2>"$$out.error" || status=$$?
	    test "$$status" = 9 && test ! -s "$$out.manifest" || exit 1
	fi
endef

verify inspect-capture:
	@mode="$$MODE"
	family="$$IP_VERSION"
	tool="$$NETWORK/build/inspect/inspect"
	capture="$$mode.pcap"
	out="$$mode/observed"
	$(check_capture)
	if test "$@" = inspect-capture; then exit 0; fi
	if test "$${DNS_TTL:-0}" = 1; then
	    $(verify_renewal)
	elif test "$${DNS_TCP:-0}" = 1; then
	    if test "$$mode" = encoded; then
	        if grep -aq 'Network DNS TCP' "$$mode.log"; then exit 1; fi
	    else
	        $(verify_dns_tcp)
	    fi
	fi
	awk -v mode="$$mode" -v reader="$${SEPARATE_READER:-0}" '/^Network resource cost / {
	    if (NF!=10 || $$4>2 || seen[$$4]++ || $$5<=0 || $$6<=0 || $$7<=0) bad=1
	    print $$4,$$5,$$6,$$7,$$8,$$9,$$10
	} END {exit bad || !seen[0] || (!seen[1] && mode!="replace") || (reader ? seen[2] : !seen[2])}' "$$mode.log" | sort >"$$out.costs"
	cat "$$out.costs"
	# The delayed manifest leaves both workers waiting for body bytes.
	# Require each wait to terminate and each response to make progress.
	if test "$$mode" = resources && test "$${DELAY_MANIFEST:-0}" = 1; then
	    test -f "$$mode/site/delayed"
	    awk '/^Network resource reads / {
	        if (NF!=12 || $$10>$$11 || $$10>$$12 || $$4!=$$5+$$6 || $$7!=$$8+$$9 || $$5<1 || $$6<1 || $$8<1 || $$9<1 || $$10<1) exit 1
	        found++
	    } END {if (found!=1) exit 1}' "$$mode.log"
	    echo 'PASS: overlapping reads, separate timeouts and delivery to both owners'
	fi
	grep -aq 'Network reader has no device' "$$mode.log"
	grep -aq 'Network supervisor has no device' "$$mode.log"
	if test "$${SEPARATE_READER:-0}" = 1; then
	    if grep -aq 'Network concurrent HTTP asset verified' "$$mode.log"; then exit 1; fi
	    if test "$$mode" = reader-altered; then
	        grep -aq 'Network separate reader refused asset' "$$mode.log"
	        if grep -aq 'Network separate reader verified' "$$mode.log"; then exit 1; fi
	    else
	        grep -aq 'Network separate reader verified 8192 bytes' "$$mode.log"
	        if grep -aq 'Network separate reader refused' "$$mode.log"; then exit 1; fi
	    fi
	else grep -aq 'Network concurrent HTTP asset verified' "$$mode.log"
	fi
	if test "$$mode" != encoded; then
	    grep -aq 'Network manifest, stylesheet and badge verified on one HTTP connection' "$$mode.log"
	    if test "$$mode" = replace; then
	        grep -aq 'Cathedral kernel: initial program stopped: Returned(12)' "$$mode.log"
	    else
	        grep -aq 'Network HTTP service released two orderly connections' "$$mode.log"
	        if test "$$mode" = reader-altered; then
	            grep -aq 'Cathedral kernel: initial program stopped: Returned(4)' "$$mode.log"
	        else grep -aq 'Cathedral kernel: initial program stopped: Returned(0)' "$$mode.log"
	        fi
	    fi
	else
	    grep -aq 'Network unsupported content coding refused and session retired' "$$mode.log"
	    grep -aq 'Network HTTP service released one orderly connection and one cancelled session' "$$mode.log"
	    grep -aq 'Cathedral kernel: initial program stopped: Returned(26)' "$$mode.log"
	fi
	{
	    echo '41910|1|GET /asset HTTP/1.1|omega.invalid:18184|200|8192|identity|close'
	    echo '41911|1|GET /manifest HTTP/1.1|omega.invalid:18184|200|36|identity|-'
	    if test "$$mode" != encoded; then
	        echo '41911|2|GET /theme.css HTTP/1.1|omega.invalid:18184|200|20|identity|-'
	        echo '41911|3|GET /badge.svg?theme=blue HTTP/1.1|omega.invalid:18184|200|30|identity|close'
	    fi
	    if test "$${DNS_TTL:-0}" = 1; then
	        echo '41912|1|GET /theme.css HTTP/1.1|omega.invalid:18184|200|20|identity|close'
	        if test "$$mode" != replace; then
	            echo '41913|1|GET /badge.svg?theme=blue HTTP/1.1|omega.invalid:18184|200|30|identity|close'
	        fi
	    fi
	} >"$$out.expected"
	LC_ALL=C sort "$$mode/access.log" | cmp - "$$out.expected"
	timeout 15 tshark -r "$$capture" -d tcp.port==18184,http -o tcp.check_checksum:TRUE -Y http.request -Tfields \
	    -e tcp.srcport -e http.request.uri -e http.host </dev/null | LC_ALL=C sort >"$$out.tshark"
	awk -F'|' '{split($$3,request," ");print $$1 "\t" request[2] "\t" $$4}' "$$out.expected" | LC_ALL=C sort | cmp - "$$out.tshark"
	echo "PASS: $$mode IPv$$family HTTP requests and independent transfer"

replay:
	@export DNS_TTL=0 DNS_TCP=0
	tool=build/inspect/inspect
	replay() {
	    family="$$1"
	    mode="$$2"
	    capture="examples/resources/$$3.pcap"
	    out="build/$$3"
	    $(check_capture)
	}
	for family in 4 6; do
	    for mode in resources encoded; do
	        replay "$$family" "$$mode" "$$mode-$$family"
	    done
	    mode=reader-altered
	    out="build/reader-altered-$$family"
	    capture="$$out.pcap"
	    gzip -dc "examples/resources/reader/altered-$$family.pcap.gz" >"$$capture"
	    $(check_capture)
	done
	replay 4 resources delayed-4
	replay 6 resources pending-6
	# In this refusal the Linux peer repeated SYN+ACK before data.
	replay 6 encoded retry-6
	test "$$(cat build/retry-6.retries)" = '0 1'

replay-dns:
	@export DNS_TTL=0 DNS_TCP=1
	tool=build/inspect/inspect
	for family in 4 6; do
	    for mode in resources alternate truncated oversize silence encoded; do
	        out="build/dns-$$mode-$$family"
	        capture="$$out.pcap"
	        gzip -cd "examples/resources/dns/$$mode-$$family.pcap.gz" >"$$capture"
	        $(check_capture)
	    done
	done

# Show packet-level truncation alongside reassembled questions and answers.
# The observations in this view alone cannot establish an app's decision.
view-dns:
	@test -s "$${CAPTURE:?Set CAPTURE to a pcap or pcapng file}"
	tool="$$NETWORK/build/inspect/inspect"
	timeout 15 "$$tool" "$$CAPTURE" --tsv udp.src_port,udp.dst_port,dns.id,dns.qtype,dns.flags.truncated,udp.payload --where 'udp.port=53'
	timeout 15 "$$tool" "$$CAPTURE" --decode dns 53 --tsv dns.id,dns.qtype,dns.flags.truncated,dns.tcp.start_packet,dns.response_to,dns.answer.a,dns.answer.aaaa.high,dns.answer.aaaa.low,dns.answer.ttl

replay-renewal:
	@export DNS_TTL=1 DNS_TCP=0
	tool=build/inspect/inspect
	for family in 4 6; do
	    for mode in retain expire replace alias; do
	        out="build/dns-$$mode-$$family"
	        capture="$$out.pcap"
	        gzip -cd "examples/resources/dns/$$mode-$$family.pcap.gz" >"$$capture"
	        $(check_capture)
	    done
	done
