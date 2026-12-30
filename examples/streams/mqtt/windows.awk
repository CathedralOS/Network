# The blocked sender can repeat bytes and probe a zero window. Keep
# each byte once by sequence position and reject conflicting evidence.
BEGIN { FS="\t"; modulo=4294967296 }
FNR==1 {next}
FNR==NR {
    if ($6!=2) bad=1
    if (++dns==1) {
        question=$2
        if ($3!="" || $4!="" || $5!="") bad=1
        next
    }
    if ($2!=question || (family==4 ? $3!=167772674 : $4!="2306139568115613696" || $5!=2)) bad=1
    answer=$1
    next
}
{
    client=$3==1883
    port=client ? $2 : $3
    held=port==41940
    if ((!client && $2!=1883) || (!held && port!=41941) || $8!=2 || $1<=answer || reset) bad=1
    flow=port ":" client
    other=port ":" !client
    if ($4==2 || $4==18) {
        if ($9!="" || initial[flow]!="" || (client ? $4!=2 || $6!=0 : $4!=18 || $6!=initial[other])) bad=1
        initial[flow]=($5+1)%modulo
        if (client) {
            first[port]=$1
            if (!held && !zero) bad=1
        }
        next
    }
    if (initial[flow]=="" || initial[other]=="" || int($4/16)%2!=1) bad=1
    bytes=length($9)/2
    offset=($5+modulo-initial[flow])%modulo
    if (bytes) {
        if (offset>length(content[flow])/2 || offset+bytes>(held && !client ? 4310 : 512)) {bad=1;next}
        overlap=length(content[flow])/2-offset
        if (overlap>bytes) overlap=bytes
        if (substr(content[flow],offset*2+1,overlap*2)!=substr($9,1,overlap*2)) bad=1
        content[flow]=content[flow] substr($9,overlap*2+1)
    }
    if (held && client && !$7) {
        if ($6!=(initial[other]+4310)%modulo || length(content[other])!=8620) bad=1
        if (!zero) zero=$1
    } else if (held && client && zero) bad=1
    if ($4==20) {
        if (!held || !client || !zero || !closed[0] || !closed[1] || bytes || offset!=55) bad=1
        reset=$1
    } else if ($4%2) {
        if (held || ($4!=17 && $4!=25) || offset+bytes!=length(content[flow])/2) bad=1
        fin[client]=($5+bytes+1)%modulo
    } else if ($4!=16 && $4!=24) bad=1
    if (!held && fin[!client]!="" && $6==fin[!client]) closed[!client]=$1
}
END {
    held_command="101f00044d5154540502001e082100012700002000000a6f6d6567612d68656c64" \
                 "8212000900000c666978747572652f68656c6402c000"
    if (content["41940:1"]!=held_command) bad=1
    # The approved active CONNECT names omega-active. Its 512-byte
    # allowance and both exact subscriptions precede the binary reply
    # check in peer.mk. The denied publication cannot consume any bytes.
    active_start="102100044d5154540502001e082100012700000200000c6f6d6567612d616374697665" \
                 "8215000900000f666978747572652f636f6d6d616e6402"
    active_end="500200016202000170020001c000a214000a00000f666978747572652f636f6d6d616e64e000"
    active_bytes=content["41941:1"]
    if (substr(active_bytes,1,length(active_start))!=active_start ||
        substr(active_bytes,length(active_bytes)-length(active_end)+1)!=active_end) bad=1
    # No PUBREC was sent on the incomplete delivery.
    if (content["41940:0"] !~ /^20[0-9a-f]+900400090002359130000c666978747572652f68656c640001000+$/) bad=1
    if (dns!=2 || !answer || !first[41940] || !first[41941] || !zero || !reset || length(content["41941:1"])!=746 || bad) exit 1
    print first[41940],zero,first[41941],closed[0],closed[1],reset
}
