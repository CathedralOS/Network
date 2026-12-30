# Included by routers.mk for the single-stream handover profile.
define verify_tcp
	tcp_fields=eth.src,eth.dst,tcp.src_port,tcp.dst_port,tcp.seq,tcp.ack,tcp.flags,tcp.checksum_status,tcp.payload
	timeout 10 "$$inspect" "$$file" --tsv "$$tcp_fields" --where tcp </dev/null >"$$summary.tcp"
	awk -v profile="$$profile" -F '\t' '
	    BEGIN {
	        station=2199023255553; first=station+1; second=station+2
	        body="6f6e650a74776f0a656e640a"
	        silent=profile=="silent" || profile=="neither"
	        last=(silent ? 5 : 4)
	        payload[1]="6f6e650a"; payload[2]=payload[3]=payload[4]="74776f0a"; payload[last]="656e640a"
	        base[1]=4294967289; base[2]=base[3]=base[4]=4294967293; base[last]=1
	    }
	    FNR==1 {next}
	    FNR==NR {
	        if ($$4==134 && $$2==first && $$5==0 && !withdraw) withdraw=$$1
	        if ($$4==134 && $$2==second && $$5==0 && !unavailable) unavailable=$$1
	        if ($$4==134 && $$2==first && $$5==2000 && !restore) restore=$$1
	        if (silent && $$4==135 && $$2==station) {
	            if ($$3==first) probe[++probes]=$$1
	            if ($$3==56298414538755) {
	                if (!withdraw) withdraw=$$1
	                discoveries++
	            }
	            if (withdraw && $$3==56298414538754) restore=$$1
	        }
	        if ($$4==136 && $$3==station) {
	            confirmed[++neighbors]=$$1
	            if ($$2!=(neighbors==2 ? second : first)) bad=1
	        }
	        next
	    }
	    {
	        if ((unavailable && $$1>unavailable) || (profile=="neither" && $$1>withdraw)) bad=1
	        router=($$1>withdraw && (!restore || $$1<restore) ? second : first)
	        if ($$9!=2 || int($$8/4)%2) bad=1
	    }
	    $$4==48181 && $$5==18181 {
	        if ($$2!=station || $$3!=router) bad=1
	        if ($$8==2) {if (syn || $$6!=4294967288) bad=1; syn=$$1}
	        if ($$10!="") {
	            sent[++segments]=$$1
	            if ($$10!=payload[segments] || $$6!=base[segments]) bad=1
	        }
	        if ($$8%2) {
	            if (close_client || $$8!=17 || $$6!=5 || $$7!=(server+13)%4294967296) bad=1
	            close_client=$$1
	        }
	        next
	    }
	    $$4==18181 && $$5==48181 {
	        if ($$2!=router || $$3!=station) bad=1
	        if ($$8==18) {if (answer || $$7!=4294967289) bad=1; answer=$$1; server=$$6+1}
	        if ($$10!="") {
	            if ($$6!=(server+length(echoed)/2)%4294967296) bad=1
	            echoed=echoed $$10
	            if (length(echoed)==8) one=$$1
	            if (length(echoed)==16) {if ($$7!=1) bad=1; two=$$1}
	            if (length(echoed)==24) end=$$1
	        }
	        if ($$8%2) {
	            if (close_server || $$7!=5 || ($$6+length($$10)/2)%4294967296!=(server+12)%4294967296) bad=1
	            close_server=$$1
	        }
	        if ($$8==16 && $$7==6 && close_client && $$6==(server+13)%4294967296) final_ack=$$1
	        next
	    }
	    {bad=1}
	    END {
	        opened=confirmed[1]>0 && confirmed[1]<syn && syn<answer && answer<sent[1] && sent[1]<one && one<withdraw
	        switched=withdraw<confirmed[2] && confirmed[2]<sent[2] && sent[2]<sent[3] && sent[3]<two
	        if (silent) {
	            missing=probes==3 && one<probe[1] && probe[1]<sent[2] && sent[2]<probe[2] && probe[2]<sent[3] && sent[3]<probe[3] && probe[3]<withdraw
	            if (!missing) bad=1
	            if (profile=="neither") exit bad || segments!=3 || neighbors!=1 || discoveries!=3 || echoed!=substr(body,1,8) || !opened || restore || close_server || close_client
	            switched=discoveries==1 && withdraw<confirmed[2] && confirmed[2]<sent[4] && sent[4]<two
	        }
	        if (profile=="lost") exit bad || segments!=3 || neighbors!=2 || echoed!=substr(body,1,16) || !opened || !switched || two>=unavailable || close_server || close_client
	        returned=two<restore && restore<confirmed[3] && confirmed[3]<sent[last] && sent[last]<end
	        closed=end<=close_server && close_server<close_client && close_client<final_ack
	        exit bad || segments!=last || neighbors!=3 || echoed!=body || !opened || !switched || !returned || !closed
	    }
	' "$$summary" "$$summary.tcp"
	first=$$(awk -F '\t' '$$4==48181 && $$8==2 {print $$1}' "$$summary.tcp")
	timeout 10 "$$inspect" "$$file" --follow "$$first" --hex </dev/null >"$$summary.follow"
	extent=12
	if test "$$profile" = lost || test "$$profile" = neither; then extent=8; fi
	for side in a b; do
	    expected=0
	    if test "$$side" = a; then
	        expected=4
	        if test "$$profile" = silent; then expected=8; fi
	    elif test "$$profile" = neither; then
	        extent=4
	    fi
	    grep -Eq '"kind":"stream".*"from":"'"$$side"'".*"extent":'"$$extent"',.*"boundary_conflict":0,"repeated_bytes":'"$$expected"',"disputed_bytes":0,' "$$summary.follow"
	done
endef

define compare_tcp
	timeout 10 tshark -r "$$file" -o tcp.check_checksum:TRUE -Y tcp -Tfields \
	    -e frame.number -e eth.src -e eth.dst -e tcp.srcport -e tcp.dstport -e tcp.seq_raw -e tcp.ack_raw -e tcp.flags -e tcp.checksum.status -e tcp.payload -e tcp.analysis.retransmission </dev/null |
	    awk -v profile="$$profile" -F '\t' '
	        function hexadecimal(value, width, digit_index, number) {
	            gsub(/:/,"",value)
	            if (length(value)!=width || value ~ /[^0-9a-f]/) exit 1
	            for (digit_index=1;digit_index<=width;digit_index++) number=number*16+index("0123456789abcdef",substr(value,digit_index,1))-1
	            return sprintf("%.0f",number)
	        }
	        BEGIN {OFS="\t"}
	        {
	            if ($$9!=1) exit 1
	            if ($$11==1) {
	                if ($$4!=48181 || $$6!=4294967293 || $$10!="74776f0a") exit 1
	                retries++
	            }
	            print $$1,hexadecimal($$2,12),hexadecimal($$3,12),$$4,$$5,$$6,$$7,hexadecimal(substr($$8,3),4),2,$$10
	        }
	        END {if (retries!=(profile=="silent" ? 2 : 1)) exit 1}
	    ' >"$$LABDIR/tcp.tsv"
	tail -n +2 "$$summary.tcp" | cmp - "$$LABDIR/tcp.tsv"
	awk -v profile="$$profile" '
	    $$3=="DROP" {
	        rules++
	        if (profile=="silent" || profile=="neither") {
	            if ($$4=="ipv6-icmp" && $$1==3 && $$2==216) requests[$$6]++
	            if ($$4=="tcp" && $$6=="router2" && $$1==2 && $$2==128) lost++
	            if ($$4=="tcp" && $$6=="router3" && $$1==0 && $$2==0) unused++
	        } else if ($$1==1 && $$2==64 && $$4=="tcp" && $$6=="router3") lost++
	    }
	    END {
	        if (lost!=1) exit 1
	        if (profile=="silent") exit rules!=2 || requests["router2"]!=1
	        if (profile=="neither") exit rules!=4 || requests["router2"]!=1 || requests["router3"]!=1 || unused!=1
	        exit rules!=1
	    }
	' "$$LABDIR/drops.log"
endef
