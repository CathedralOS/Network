# Check one approved download connection and one concurrent asset. A
# repeated TCP segment contributes only its verified new suffix. A gap
# or conflicting byte invalidates the trace, including reset sessions.
BEGIN { final_port=resume ? 41912 : 41911; FS="\t"; modulo=4294967296; maximum=sized ? (family==4 ? 1460 : 1440) : 536 }
FNR==1 {next}
FNR==NR {
    if ($6!=2) bad=1
    if (++dns==1) {
        identifier=$2
        if (identifier=="" || $3!="" || $4!="" || $5!="") bad=1
        next
    }
    if ($2!=identifier || (family==4 ? $3!=167772674 : $4!="2306139568115613696" || $5!=2)) bad=1
    answer=$1
    next
}
{
    client=$3==18184
    port=client ? $2 : $3
    if ((!client && $2!=18184) || (port!=41910 && port!=41911 && port!=final_port) || $1<=answer || $8!=2) bad=1
    if (resume && port==41911 && client && started[41912]) bad=1
    if (resume && port==41911 && client) last_prefix=$1
    flow=port ":" client
    other=port ":" !client
    count=length($9)/2
    # A Linux segment already in flight can be captured after the
    # outbound reset. It must match earlier server data, flags, sequence, ACK and window.
    # No new bytes or connection state are accepted after cancellation.
    if (stopped[port]) {
        if (client || !count || !((flow,$4,$5,$6,$7,$9) in payload)) bad=1
        late++
        late_bytes+=count
        repeats++
        repeated+=count
        next
    }
    if (count>(port==41910 ? 536 : maximum) || (client && count>32)) bad=1
    if (!client && count && port!=41910) {
        segments++
        if (count>largest) largest=count
    }
    if ($4==2 || $4==18) {
        if (count || initial[flow]!="" || (client ? $4!=2 || $6!=0 : $4!=18 || $6!=initial[other])) bad=1
        initial[flow]=($5+1)%modulo
        if (client) started[port]=$1
        next
    }
    if (initial[flow]=="" || initial[other]=="") bad=1
    if (resume && port==41911 && client) prefix_ack=($6+modulo-initial[other])%modulo
    offset=($5+modulo-initial[flow])%modulo
    if ($4==20) {
        if (!client || port!=final_port || mode=="ranges" || count || fin[flow] || fin[other] ||
            offset!=length(data[flow])/2 || $6!=(initial[other]+length(data[other])/2)%modulo) bad=1
        stopped[port]=$1
        next
    }
    if ($4!=16 && $4!=17 && $4!=24 && $4!=25) bad=1
    if (count) {
        if (!client && port==final_port) payload[flow,$4,$5,$6,$7,$9]=1
        if (!client && !first_reply[port]) first_reply[port]=$1
        overlap=length(data[flow])-2*offset
        if (overlap<0 || offset+count>32768 || fin[flow]) bad=1
        if (overlap>0) {
            common=overlap<length($9) ? overlap : length($9)
            if ("x" substr(data[flow],2*offset+1,common)!="x" substr($9,1,common)) bad=1
            repeats++
            repeated+=common/2
        }
        data[flow]=data[flow] substr($9,overlap+1)
    }
    if ($4%2) {
        if (offset+count!=length(data[flow])/2) bad=1
        fin[flow]=($5+count+1)%modulo
    }
    if (fin[other]!="" && $6==fin[other]) closed[other]=$1
}
END {
    if (dns!=2 || !answer || !started[41910] || !started[41911] || !first_reply[41910] || !first_reply[41911]) bad=1
    if (!closed["41910:0"] || !closed["41910:1"] || started[41911]>=closed["41910:1"]) bad=1
    if (resume) {
        boundary=index(data["41911:0"],"0d0a0d0a")
        if (boundary<1 || length(data["41911:0"])!=boundary+7+8192 || prefix_ack!=length(data["41911:0"])/2) bad=1
        if (!started[41912] || !first_reply[41912] || !last_prefix || last_prefix>=started[41912] ||
            fin["41911:1"] || stopped[41911] || length(data["41911:1"])!=208 ||
            length(data["41911:0"])<=8192 || started[41912]<=first_reply[41911]) bad=1
        print started[41911], started[41912], length(data["41911:1"])/2, length(data["41911:0"])/2 >prefix ".prefix"
    }
    if (mode=="ranges") {
        if (!closed[final_port ":0"] || !closed[final_port ":1"] || started[41910]>=closed[final_port ":1"]) bad=1
    } else if (!stopped[final_port] || started[41910]>=stopped[final_port]) bad=1
    if (sized && largest!=maximum) bad=1
    if (bad) exit 1
    requests=data["41911:1"] data["41912:1"]
    replies=data["41911:0"] data["41912:0"]
    print late+0, late_bytes+0 >prefix ".late"
    print maximum, largest, segments, length(requests)/2, length(replies)/2, length(data["41910:0"])/2 >prefix ".sizes"
    print requests >prefix ".requests.hex"
    print replies >prefix ".replies.hex"
    print started[41910], started[final_port], stopped[final_port]+0, repeats+0, repeated+0
}
