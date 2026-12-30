SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
.PHONY: replay verify replay-token
.DEFAULT_GOAL := replay
NETWORK ?= $(CURDIR)
APP := $(NETWORK)/examples/streams/sntp

define messages
	case "$$family" in
	    4) guest=10.0.2.15; peer=10.0.2.2;;
	    6) guest=2001:db8:1::15; peer=2001:db8:1::2;;
	    *) exit 1;;
	esac
	case "$$profile" in
	    observed) leap=0; stratum=8; reference=2139029761; status=0;;
	    alarm) leap=3; stratum=0; reference=0; status=71;;
	    *) exit 1;;
	esac
	inspect() { timeout 15 "$(NETWORK)/build/inspect/inspect" "$$capture" "$$@" </dev/null; }
	inspect --tsv frame.number --where \
	    "tcp || (udp && !udp.port=67 && !((ipv$$family.src==$$guest && ipv$$family.dst==$$peer && (udp.dst_port=53 || udp.dst_port=123)) || (ipv$$family.src==$$peer && ipv$$family.dst==$$guest && (udp.src_port=53 || udp.src_port=123))))" >"$$out.other"
	test "$$(wc -l <"$$out.other")" = 1
	inspect --tsv dns.id,dns.qtype,dns.answer.a,dns.answer.aaaa.high,dns.answer.aaaa.low,dns.answer.ttl --where \
	    '(udp.port=41674 && dns.qname=omega.invalid) || (udp.port=41922 && dns.qname=catalog.invalid)' >"$$out.dns"
	inspect --tsv udp.src_port,udp.dst_port,udp.length,udp.checksum_status,udp.payload --where 'udp && !udp.port=67' >"$$out.tsv"
	awk -v token="$$token" -v family="$$family" -v profile="$$profile" -f "$(APP)/packet.awk" "$$out.dns" "$$out.tsv" >"$$out.frames"
endef

define observe
	read -r request response receive transmit <"$$out.frames"
	inspect --tsv ntp.leap,ntp.version,ntp.mode,ntp.stratum,ntp.reference_id,ntp.origin,ntp.receive,ntp.transmit --where 'udp.port=123' >"$$out.ntp"
	# printf preserves the complete unsigned 32.32 words, including
	# fractions too small to represent in a floating point timestamp.
	{
	    printf '%s\t0\t4\t3\t0\t0\t0\t0\t%u\n' "$$request" "0x$$token"
	    printf '%s\t%s\t4\t4\t%s\t%s\t%u\t%u\t%u\n' "$$response" "$$leap" "$$stratum" "$$reference" "0x$$token" "0x$$receive" "0x$$transmit"
	} | cmp - <(tail -n+2 "$$out.ntp")
	# Independently decode the two wire timestamps. The era interval
	# of the test is 2024-01-01 through 2040-01-01, inclusive seconds.
	wire_ms() {
	    local seconds fraction
	    seconds=$$((16#$${1:0:8} - 2208988800))
	    if test "$$seconds" -lt 0; then seconds=$$((seconds+4294967296)); fi
	    test "$$seconds" -ge 1704067200 && test "$$seconds" -le 2208988800 || return 1
	    fraction=$$((16#$${1:8:8}))
	    echo $$((seconds*1000+fraction*1000/4294967296))
	}
	start=$$(wire_ms "$$receive")
	stamp=$$(wire_ms "$$transmit")
	processing=$$((stamp-start))
	test "$$processing" -ge 0
	if test "$${receive:0:8}" = "$${transmit:0:8}"; then
	    test $$((16#$${receive:8:8})) -le $$((16#$${transmit:8:8}))
	fi
	echo "PASS: IPv$$family $$profile SNTP frames $$request $$response leap $$leap stratum $$stratum peer ms $$stamp"
endef

verify:
	@family="$$IP_VERSION"
	profile="$$SNTP_CASE"
	capture=streams.pcap
	out=streams/sample
	token=e080706050403020
	if test "$${CLOCK_TOKEN:-0}" = 1; then
	    test "$$(grep -acF 'Network serial lease released and stale read denied' streams.log)" = 1
	    case "$$TOKEN_CASE" in
	        supplied)
	            grep -aFq 'Network serial public token received' streams.log
	            printf 'CT1?' | cmp - streams/request
	            printf 'CT1!' | cmp - <(head -c4 streams/reply)
	            test "$$(stat -c %s streams/reply)" = 12
	            token=$$(tail -c8 streams/reply|od -An -tx1 -v|tr -d ' \n')
	            test "$$token" != e080706050403020;;
	        partial)
	            grep -aFq 'Network serial reply timed out' streams.log
	            printf 'CT1!pre' | cmp - streams/reply
	            token=none;;
	        malformed)
	            grep -aFq 'Network serial reply header refused' streams.log
	            printf 'CT2!refused!' | cmp - streams/reply
	            token=none;;
	        zero)
	            grep -aFq 'Network serial zero token refused' streams.log
	            printf 'CT1!\0\0\0\0\0\0\0\0' | cmp - streams/reply
	            token=none;;
	        absent)
	            grep -aFq 'Network serial reply timed out' streams.log
	            test ! -e streams/reply && test ! -e streams/request
	            token=none;;
	        *) exit 1;;
	    esac
	fi
	$(messages)
	if test "$$token" != none; then
	    $(observe)
	    provider='Network UDP clock and resolver grants released'
	else
	    status=73
	    provider='Network UDP closed unused clock grant and released resolver'
	    grep -aFq 'Network SNTP token unavailable, closed without sending' streams.log
	    if grep -aFq 'Network SNTP sample ' streams.log; then exit 1; fi
	fi
	for marker in \
	    'Network supervisor has no device' \
	    'Network reader has no device' \
	    'Network two connected UDP grants ready' \
	    "$$provider" \
	    'Network catalog.invalid A and AAAA matched on one UDP grant' \
	    "Cathedral kernel: initial program stopped: Returned($$status)"; do
	    test "$$(grep -acF "$$marker" streams.log)" = 1
	done
	if test "$$token" != none; then
	    if test "$$profile" = observed; then
	        grep -aFq 'Network SNTP peer time is unauthenticated' streams.log
	    else
	        grep -aFq 'Network SNTP refused unsynchronized peer' streams.log
	        stamp=0
	        processing=0
	    fi
	    awk -v leap="$$leap" -v stratum="$$stratum" -v reference="$$reference" -v stamp="$$stamp" -v processing="$$processing" '
	        /^Network SNTP sample / {
	            if (NF!=9 || $$4!=leap || $$5!=stratum || $$6!=reference || $$7!~/^[0-9]+$$/ || $$7>=2000 ||
	                $$7%10 || $$8!=processing || $$8>$$7+11 || $$9!=stamp) bad=1
	            samples++
	        }
	        END {exit bad || samples!=1}
	    ' streams.log
	fi
	grep -Fq 'Disabled control of system clock' streams/chronyd.log
	grep -Fq 'config catalog.invalid is 192.0.2.93' streams-dns.log
	grep -Fq 'config catalog.invalid is 2001:db8::93' streams-dns.log
	timeout 15 tshark -nr "$$capture" -o udp.check_checksum:TRUE -Y 'udp && !(udp.port == 67)' \
	    -Tfields -e frame.number -e udp.srcport -e udp.dstport -e udp.length -e udp.checksum.status -e udp.payload </dev/null |
	    awk -F '\t' 'BEGIN {OFS="\t"} $$5!=1 {exit 1} {print $$1,$$2,$$3,$$4,2,$$6}' >streams/tshark.tsv
	tail -n +2 "$$out.tsv" | cmp - streams/tshark.tsv
	if test "$$token" != none; then
	    timeout 15 tshark -nr "$$capture" -Y 'udp.port==123' -Tfields -e frame.number -e ntp.flags.li -e ntp.flags.vn -e ntp.flags.mode -e ntp.stratum </dev/null >streams/tshark.ntp
	    tail -n+2 "$$out.ntp" | cut -f1-5 | cmp - streams/tshark.ntp
	else test ! -s streams/sample.frames
	fi
	echo "PASS: independent DNS and SNTP grants, TShark, chronyd and guest status $$status"

replay:
	@for family in 4 6; do
	    for profile in observed alarm; do
	        capture="$(APP)/$$profile-$$family.pcap"
	        out="build/sntp-$$profile-$$family"
	        token=e080706050403020
	        $(messages)
	        $(observe)
	    done
	done

# Compare the transmitted and echoed words with the helper's recorded
# output. The public token is already visible in both network packets.
replay-token:
	@for family in 4 6; do
	    for mode in observed alarm malformed zero partial absent; do
	        capture="$(APP)/token/$$mode-$$family.pcap"
	        out="build/sntp-token-$$mode-$$family"
	        profile=observed
	        if test "$$mode" = alarm; then profile=alarm; fi
	        case "$$mode" in
	            observed|alarm)
	                token=$$(awk -F '\t' -v family="$$family" -v mode="$$mode" \
	                    '$$1==family && $$2==mode { print $$3; rows++ } END {exit rows!=1 || NR!=5}' "$(APP)/token/supplied.tsv")
	                test "$$token" != e080706050403020;;
	            *) token=none;;
	        esac
	        $(messages)
	        if test "$$token" = none; then
	            test ! -s "$$out.frames"
	            echo "PASS: IPv$$family $$mode only DNS"
	        else
	            $(observe)
	        fi
	    done
	done
