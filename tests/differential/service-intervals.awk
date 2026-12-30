# Group TShark's packet, transport and message evidence by service.
# Both guest recordings use a single microsecond clock. Work in integer
# microseconds, retaining the first packet as origin through filtering.
BEGIN { FS=OFS="\t" }
$1>cutoff {
    source=($5=="" ? $7 : $5)
    destination=($5=="" ? $8 : $6)
    port=(source==53 || source==18184 ? source : destination)
    if (port!=53 && port!=18184) next
    split($2,stamp,"[.]")
    bucket=int((stamp[1]*1000000+substr(stamp[2],1,6))/125000)
    key=port SUBSEP bucket
    if (packets[key]==0) first[key]=$1
    packets[key]++
    last[key]=$1
    if (destination==port) clients[key]++
    if ($5!="") tcp[key]++
    captured[key]+=$3
    original[key]+=$4
    control=($9=="True" || $10=="True" || $11=="True" || $9==1 || $10==1 || $11==1)
    message=($12!="" || $13!="" || $14!="")
    controls[key]+=control
    messages[key]+=message
    if (control || message) completing[key]++
}
END {
    for (key in packets) {
        split(key,parts,SUBSEP)
        print parts[1],parts[2],packets[key],clients[key]+0,packets[key]-clients[key],tcp[key]+0,packets[key]-tcp[key],captured[key],original[key],first[key],last[key],completing[key]+0,controls[key],messages[key]
    }
}
