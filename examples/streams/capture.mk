# Shared evidence for outbound clients and incoming worker streams.
define inspect_segments
	case "$$family" in
	    4) guest=10.0.2.15; peer=10.0.2.2;;
	    6) guest=2001:db8:1::15; peer=2001:db8:1::2;;
	    *) exit 1;;
	esac
	timeout 10 "$$inspect" "$$capture" --tsv dns.id,dns.answer.a,dns.answer.aaaa.high,dns.answer.aaaa.low,udp.checksum_status \
	    --where 'dns.qname=omega.invalid' </dev/null >"$$summary.dns"
	timeout 10 "$$inspect" "$$capture" --tsv tcp.src_port,tcp.dst_port,tcp.flags,tcp.seq,tcp.ack,tcp.window,tcp.checksum_status,tcp.payload \
	    --where tcp </dev/null >"$$summary"
	timeout 10 "$$inspect" "$$capture" --tsv tcp.src_port --where \
	    "tcp && !((ipv$$family.src==$$guest && ipv$$family.dst==$$peer) || (ipv$$family.src==$$peer && ipv$$family.dst==$$guest))" </dev/null >"$$summary.other"
	test "$$(wc -l <"$$summary.other")" = 1
endef

define verify_segments
	timeout 10 tshark -r "$$capture" -o tcp.check_checksum:TRUE -Y tcp -Tfields -e frame.number -e tcp.srcport -e tcp.dstport -e tcp.flags \
	    -e tcp.seq_raw -e tcp.ack_raw -e tcp.window_size_value -e tcp.checksum.status -e tcp.payload </dev/null |
	    while IFS=$$'\t' read -r packet source destination flags sequence ack window checksum payload; do
	        test "$$checksum" = 1
	        printf '%s\t%s\t%s\t%d\t%s\t%s\t%s\t2\t%s\n' "$$packet" "$$source" "$$destination" "$$flags" "$$sequence" "$$ack" "$$window" "$$payload"
	    done >streams/tshark.tsv
	tail -n +2 "$$summary" | cmp - streams/tshark.tsv
endef
