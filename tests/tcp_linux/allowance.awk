# Check each byte interval and closure independently on all three flows.
BEGIN {
    FS="\t"; modulo=4294967296; base=4294967294
    request[1]="616263"; reply[1]="6f6b"
    request[2]="64656667"; reply[2]="646f6e6521"
    request[3]="706172616c6c656c"; reply[3]="6772616e746564"
}
NR==1 { next }
{
    if (NF!=8 || $7!=2 || $5=="" || $6=="" || length($8)%2) bad=1
    bytes=length($8)/2
    from_client=$2>49160 && $2<=49163
    flow=from_client ? $2-49160 : $3-49160
    if (flow<1 || flow>3 || (from_client ? $3 : $2)!=18180+flow) bad=1
    if (from_client && $4==2) {
        if (opened[flow] || $5!=base-1 || $6!=0 || bytes) bad=1
        opened[flow]=$1
        next
    }
    if (!opened[flow]) bad=1
    if (!from_client && $4==18) {
        if (accepted[flow] || $6!=base || bytes) bad=1
        accepted[flow]=$1
        peer[flow]=($5+1)%modulo
        next
    }
    if (!accepted[flow] || closed[flow]) bad=1
    if (from_client) {
        if ($5!=(base+sent[flow])%modulo) bad=1
        if (bytes) {
            if ($4!=24 || bytes>3 || ("x" $8)!=("x" substr(request[flow],1+2*sent[flow],2*bytes))) bad=1
            if (sent[flow]!=acked[flow] || $6!=peer[flow]) bad=1
            sent[flow]+=bytes
        } else if ($4==17 || $4==20) {
            if (closing[flow] || !fin[flow] || ($4==20)!=(flow==2)) bad=1
            if ($6!=(peer[flow]+received[flow]+1)%modulo) bad=1
            closing[flow]=$1
            if (flow==2) closed[flow]=$1
        } else if ($4!=16) bad=1
    } else {
        if ($5!=(peer[flow]+received[flow]+(fin[flow] ? 1 : 0))%modulo) bad=1
        acked[flow]=($6+modulo-base)%modulo
        if (closing[flow]) {
            if ($4!=16 || bytes || acked[flow]!=sent[flow]+1) bad=1
            closed[flow]=$1
            next
        }
        if (acked[flow]>sent[flow]) bad=1
        if ($4!=16 && $4!=17 && $4!=24 && $4!=25) bad=1
        if (bytes) {
            if (fin[flow] || ("x" $8)!=("x" substr(reply[flow],1+2*received[flow],2*bytes))) bad=1
            received[flow]+=bytes
        }
        if ($4==17 || $4==25) {
            if (fin[flow] || received[flow]*2!=length(reply[flow]) || acked[flow]!=sent[flow]) bad=1
            fin[flow]=$1
        }
    }
}
END {
    for (flow=1; flow<=3; flow++) {
        if (!closed[flow] || sent[flow]*2!=length(request[flow]) || received[flow]*2!=length(reply[flow])) bad=1
    }
    if (closed[1]>=opened[2] || closed[1]>=opened[3] || opened[2]>=closed[3] || opened[3]>=closed[2]) bad=1
    if (bad) exit 1
    print "IPv" family " grant replay verified requests 3+4, replies 2+5, concurrent 8/7, two closes, one reset"
}
