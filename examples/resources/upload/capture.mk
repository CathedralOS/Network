# The isolated PUT fixture uses one client port per task. Reject any
# traffic to a third peer. The two approved sockets must overlap.
define check_upload
	case "$$family" in
	    4) guest=10.0.2.15; peer=10.0.2.2;;
	    6) guest=2001:db8:1::15; peer=2001:db8:1::2;;
	    *) exit 1;;
	esac
	case "$$mode" in upload|retry|conflict-put|early) ;; *) exit 1;; esac
	inspect() { timeout 15 "$$tool" "$$capture" "$$@" </dev/null; }
	hex() { od -An -tx1 -v | tr -d ' \n'; }
	records() { printf '%04d\000\377\r\n' {0..1023}; }
	request() { printf 'GET %s HTTP/1.1\r\nHost: omega.invalid:18184\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n' "$$1"; }
	{
	    printf 'PUT /drop/records.bin HTTP/1.1\r\nHost: omega.invalid:18184\r\nAccept-Encoding: identity\r\n'
	    printf 'Content-Type: application/octet-stream\r\nContent-Length: 8192\r\n\r\n'
	    records
	    if test "$$mode" != early && test "$$mode" != conflict-put; then request /drop/records.bin; fi
	} >"$$out.expected"
	inspect --tsv dns.id,dns.qtype,dns.answer.a,dns.answer.aaaa.high,dns.answer.aaaa.low,udp.checksum_status --where 'udp.port=53 && dns.qname=omega.invalid' >"$$out.dns"
	awk -F '\t' -v family="$$family" '
	    NR==2 {id=$$2; if ($$7!=2 || $$2=="" || $$3!=(family==4 ? 1 : 28) || $$4!="" || $$5!="") bad=1}
	    NR==3 {if ($$7!=2 || $$2!=id || $$3!=(family==4 ? 1 : 28) || (family==4 ? $$4!=167772674 : $$5!="2306139568115613696" || $$6!=2)) bad=1}
	    END {exit bad || NR!=3}
	' "$$out.dns"
	inspect --tsv frame.number --where \
	    "(udp.port=53 || tcp) && !((ipv$$family.src==$$guest && ipv$$family.dst==$$peer && (udp.dst_port=53 || tcp.dst_port=18184)) || (ipv$$family.src==$$peer && ipv$$family.dst==$$guest && (udp.src_port=53 || tcp.src_port=18184)))" >"$$out.other"
	test "$$(wc -l <"$$out.other")" = 1
	inspect --tsv tcp.src_port,tcp.dst_port,tcp.flags,tcp.seq,tcp.ack,tcp.payload,tcp.checksum_status --where tcp >"$$out.tcp"
	awk -F '\t' -v mode="$$mode" -v expected="$$(hex <"$$out.expected")" \
	    -v early="$$(printf 'HTTP/1.1 413 ' | hex)" -v refusal="$$(printf 'HTTP/1.1 409 Conflict\r\n' | hex)" '
	    NR==1 {next}
	    {
	        outgoing=$$3==18184
	        client=outgoing ? $$2 : $$3
	        if ($$8!=2 || int($$4/4)%2 || (client!=41910 && client!=41911)) bad=1
	        bytes=length($$7)/2
	        if ($$4==2) {
	            if (!outgoing || syn[client] || bytes) bad=1
	            syn[client]=$$1
	            first[client]=$$5+1
	        }
	        if (!syn[client]) bad=1
	        if ($$4==18) {
	            if (outgoing || bytes || $$6!=first[client]) bad=1
	            start[client]=($$5+1)%4294967296
	        }
	        if (bytes && !outgoing && !response[client]) response[client]=$$1
	        if ($$4%2) {
	            if (!outgoing) ended[client]=$$1
	            else {
	                if (!ended[client]) bad=1
	                fin[client]=$$1
	                ack[client]=($$5+bytes+1)%4294967296
	            }
	        }
	        if (!outgoing && $$4==16 && fin[client] && $$6==ack[client]) closed[client]=$$1
	        if (client!=41911 || !bytes) next
	        if (!outgoing) {
	            if (mode=="conflict-put" || mode=="early") {
	                if ($$5!=(start[client]+length(reply)/2)%4294967296 || (mode=="early" ? $$6<first[client]+150 || $$6>=first[client]+8342 : $$6!=first[client]+8342)) bad=1
	                reply=reply $$7
	            }
	            next
	        }
	        if (bytes>256 || (mode=="early" && $$6!=start[client])) bad=1
	        if ($$5!=first[client]+length(sent)/2) {
	            if (mode!="retry" || repeated || bytes!=256 || !selected || $$5!=sequence || $$7!=payload) bad=1
	            repeated=$$1
	            next
	        }
	        if (length(sent)==300) first_body=$$1
	        if (bytes==256 && !selected) {
	            selected=$$1
	            sequence=$$5
	            payload=$$7
	        }
	        if (length(sent)>=16684 && !response[client]) bad=1
	        sent=sent $$7
	    }
	    END {
	        if (!closed[41910] || !response[41910] || !response[41911] || syn[41910]>=response[41911] || syn[41911]>=closed[41910]) bad=1
	        if (mode=="retry" ? !selected || !repeated : repeated) bad=1
	        if (mode=="early" ? length(sent)<300 || length(sent)>=16684 || sent!=substr(expected,1,length(sent)) : sent!=expected) bad=1
	        if (mode=="early") {
	            if (fin[41911] || index(reply,early)!=1) bad=1
	        } else if (mode=="conflict-put" ? fin[41911] || ended[41911] || index(reply,refusal)!=1 : !closed[41911]) bad=1
	        print syn[41910],syn[41911],first_body+0,repeated+0,selected+0,sequence+0,length(sent)/2
	        exit bad
	    }
	' "$$out.tcp" >"$$out.flows"
	read -r asset page first_body repeated selected sequence sent <"$$out.flows"
	inspect --follow "$$asset" --raw-a >"$$out.asset"
	request /asset | cmp - "$$out.asset"
	inspect --follow "$$asset" --object 1 >"$$out.download"
	printf 'resource%.0s' {1..1024} | cmp - "$$out.download"
	if test "$$mode" = conflict-put || test "$$mode" = early; then
	    status=0
	    inspect --follow "$$page" --raw-a >"$$out.request" 2>"$$out.error" || status=$$?
	    test "$$status" = 9 && test ! -s "$$out.request" || exit 1
	else
	    inspect --follow "$$page" --raw-a >"$$out.request"
	    cmp "$$out.expected" "$$out.request"
	    inspect --follow "$$page" --large --decode http --tsv http.request.method,http.content_length --where http.request.method >"$$out.methods"
	    awk -F '\t' 'NR==2 && $$2=="PUT" && $$3==8192 {put++} NR==3 && $$2=="GET" && $$3=="" {readback++} END {exit NR!=3 || put!=1 || readback!=1}' "$$out.methods"
	    inspect --follow "$$page" --full --http >"$$out.http"
	    grep -Fq '"header":150,"payload":8192,"request":1' "$$out.http"
	    grep -Fq '"request":1,"status_code":201' "$$out.http"
	    grep -Fq '"request":2,"status_code":200' "$$out.http"
	    test "$$(grep -Fc '"items":2,"boundary":"fin","status":"fin"' "$$out.http")" = 2
	    inspect --follow "$$page" --object 2 >"$$out.readback"
	    records | cmp - "$$out.readback"
	fi
	echo "PASS: $$mode IPv$$family binary PUT and concurrent asset, first body $$first_body, repeat $$repeated"
endef
