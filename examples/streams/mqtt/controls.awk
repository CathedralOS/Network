# Directional QoS 2 progress is independent. Both directions may
# legitimately use packet identifier 1 at the same time.
BEGIN { FS="\t" }
NR==1 {next}
{
    side=$2 ":" $3
    if ($2>1 || $3>1) bad=1
    kind=$4
    if (($4>=3 && $4<=7) && $5!=1) bad=1
    if (($4==8 || $4==9) && $5!=9) bad=1
    if (($4==10 || $4==11) && $5!=10) bad=1
    if ($4==3) {
        if ($6!=2 || $7!=256 || $2!=1) bad=1
        published[$3]=$1
    }
    if ($4==5 && !received) received=$1
    sequence[side]=sequence[side] " " kind
}
END {
    if (sequence["0:1"]!=" 1 8 12" || sequence["0:0"]!=" 2 9") bad=1
    if (sequence["1:1"]!=" 1 8 3 5 6 7 12 10 14" || sequence["1:0"]!=" 2 9 3 5 6 7 13 11") bad=1
    if (bad || !published[0] || !published[1] || received<published[0] || received<published[1]) exit 1
}
