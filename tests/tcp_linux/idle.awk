# Verify TCP sequence spaces independently of keepalive heuristics.
# Columns are packet, epoch, source port, destination port, sequence,
# acknowledgment, flags, checksum status and payload hex.
BEGIN {
    FS="\t"
    modulus=4294967296
    expected[1]="6f6e650a"
    expected[2]="74776f0a"
    probes[1]=2
    probes[2]=probes[3]=3
}
function reject(reason) {
    print "Unexpected",reason,"at",FNR >"/dev/stderr"
    failed=1
    exit 1
}
FNR==1 {next}
{
    if (NF!=9 || $8!=2) reject("shape or checksum")
    client=$3>=49161 && $3<=49163
    owner=client ? $3-49160 : $4-49160
    if (owner<1 || owner>3 || (client ? $4 : $3)!=18180+owner) reject("tuple")
    initial=4294967292+owner
    first=(initial+1)%modulus
    if (client && $7==2) {
        if (syn[owner]++ || $5!=initial || $6!=0 || $9!="") reject("SYN")
        next
    }
    if (!client && $7==18) {
        if (!syn[owner] || opened[owner]++ || $6!=first || $9!="") reject("SYN ACK")
        peer[owner]=($5+1)%modulus
        previous[owner]=$2
        next
    }
    if (!opened[owner]) reject("packet before opening")
    if (!established[owner]) {
        if (!client || $7!=16 || $5!=first || $6!=peer[owner] || $9!="") reject("opening ACK")
        established[owner]=1
        next
    }
    if (answers[owner]<probes[owner]) {
        if ($7!=16 || $9!="") reject("traffic during idle period")
        if (client) {
            if (sent[owner]!=answers[owner] || $5!=initial || $6!=peer[owner]) reject("probe")
            wait=(sent[owner]==0 || owner==1 || (owner==2 && sent[owner]==2)) ? 2 : 1
            elapsed=$2-previous[owner]
            if (elapsed<wait-0.05 || elapsed>wait+0.40) reject("probe spacing")
            previous[owner]=$2
            ++sent[owner]
        } else {
            if (sent[owner]!=answers[owner]+1 || $6!=first || $5!=peer[owner]) reject("probe ACK")
            ++answers[owner]
        }
        next
    }
    if (owner==3 || final[owner]) reject("traffic on retired flow")
    if ($7!=16 && $7!=17 && $7!=24 && $7!=25) reject("data flags")
    fin=$7%2
    if (client) {
        if (length(request[owner])==0) {
            if ($9!=expected[owner] || $5!=first || $6!=peer[owner] || fin) reject("request")
            request[owner]=$9
        } else {
            if ($9!="" || $5!=(first+4)%modulus || finish[owner]) reject("client sequence")
            if (fin && (!closed[owner] || $6!=(peer[owner]+5)%modulus)) reject("client FIN")
            if (fin) finish[owner]=1
        }
    } else {
        if (request[owner]!=expected[owner] || $6!=(first+4+finish[owner])%modulus) reject("server ACK")
        if ($5!=(peer[owner]+length(response[owner])/2+closed[owner])%modulus) reject("server sequence")
        response[owner]=response[owner] $9
        if (fin && (closed[owner] || response[owner]!=expected[owner])) reject("server FIN")
        if (fin) closed[owner]=1
        if (finish[owner]) final[owner]=1
    }
}
END {
    if (failed) exit 1
    for (owner=1; owner<=3; ++owner) {
        if (sent[owner]!=probes[owner] || answers[owner]!=probes[owner]) reject("probe count")
        if (owner!=3 && (!final[owner] || response[owner]!=expected[owner])) reject("incomplete reply")
    }
    print "Eight probes and replies, two exact four-byte exchanges and clean closes"
}
