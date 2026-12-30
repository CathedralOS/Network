# Read raw fields from TShark. Its optional keepalive annotation can
# omit wrapped sequence numbers. Do not use that heuristic as the oracle.
BEGIN { FS=OFS="\t"; modulo=4294967296 }
{
    outgoing=($3>=49161 && $3<=49163)
    port=outgoing ? $4 : $3
    if(port<18181 || port>18183) exit 1
    if($5=="0x0002" && outgoing) opening[port]=$6
    if($5=="0x0012" && !outgoing) server[port]=($6+1)%modulo
    if($8 || $5!="0x0010") next
    split($2,clock,"[.]")
    if(outgoing && $6==opening[port] && $7==server[port]) {
        if(pending[port]) bad=1
        pending[port]=$1
        seconds[port]=clock[1]
        fraction[port]=clock[2]
        print $1,1,"","",1,""
        requests++
    }
    if(!outgoing && pending[port]) {
        if($6!=server[port] || $7!=(opening[port]+1)%modulo) bad=1
        ticks=(clock[1]-seconds[port])*1000000000+clock[2]-fraction[port]
        if(ticks<=0) bad=1
        print $1,"",1,pending[port],1,ticks
        pending[port]=0
        responses++
    }
}
END { if(bad || requests!=8 || responses!=8) exit 1 }
