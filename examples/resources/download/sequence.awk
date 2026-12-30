# Check one approved download connection and one concurrent asset. A
# repeated TCP segment contributes only its verified new suffix. A gap
# or conflicting byte invalidates the trace, including reset sessions.
BEGIN { FS="\t"; modulo=4294967296; maximum=sized ? (family==4 ? 1460 : 1440) : 536 }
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
    if ((!client && $2!=18184) || (port!=41910 && port!=41911) || $1<=answer || $8!=2) bad=1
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
    if (count>(port==41911 ? maximum : 536) || (client && count>32)) bad=1
    if (!client && count && port==41911) {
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
    offset=($5+modulo-initial[flow])%modulo
    if ($4==20) {
        if (!client || port!=41911 || mode=="ranges" || count || fin[flow] || fin[other] ||
            offset!=length(data[flow])/2 || $6!=(initial[other]+length(data[other])/2)%modulo) bad=1
        stopped[port]=$1
        next
    }
    if ($4!=16 && $4!=17 && $4!=24 && $4!=25) bad=1
    if (count) {
        if (!client && port==41911) payload[flow,$4,$5,$6,$7,$9]=1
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
    if (mode=="ranges") {
        if (!closed["41911:0"] || !closed["41911:1"] || started[41910]>=closed["41911:1"]) bad=1
    } else if (!stopped[41911] || started[41910]>=stopped[41911]) bad=1
    if (sized && largest!=maximum) bad=1
    if (bad) exit 1
    print late+0, late_bytes+0 >prefix ".late"
    print maximum, largest, segments, length(data["41911:1"])/2, length(data["41911:0"])/2, length(data["41910:0"])/2 >prefix ".sizes"
    print data["41911:1"] >prefix ".requests.hex"
    print data["41911:0"] >prefix ".replies.hex"
    print started[41910], started[41911], stopped[41911]+0, repeats+0, repeated+0
}
