# Bootstrap (A or AAAA), then independent connected DNS and SNTP sockets.
# Neither worker must wait for its peer to finish.
BEGIN {
    FS="\t"
    if (token!="none" && (length(token)!=16 || token!~/^[0-9a-f]+$/ || "x" token=="x0000000000000000")) bad=1
}
FNR==1 { next }
FNR==NR {
    frame[++records]=$1
    if (records%2 && ($4!="" || $5!="" || $6!="" || $7!="")) bad=1
    if (!(records%2) && $7!=60) bad=1
    if (records==1) bootstrap=$2
    if (records<=2 && ($2!=bootstrap || $3!=(family==4 ? 1 : 28))) bad=1
    if (records==2 && (family==4 ? $4!=167772674 : "x" $5!="x2306139568115613696" || $6!=2)) bad=1
    if (records>=3 && records<=4 && ($2!=14353 || $3!=1)) bad=1
    if (records==4 && $4!=3221226077) bad=1
    if (records>=5 && ($2!=14354 || $3!=28)) bad=1
    if (records==6 && ("x" $5!="x2306139568115548160" || $6!=147)) bad=1
    next
}
{
    if ($5!=2 || $4!=8+length($6)/2) bad=1
    if ($2==53 || $3==53) {
        if ($1!=frame[++dns]) bad=1
        port=dns<=2 ? 41674 : 41922
        if ($2!=(dns%2 ? port : 53) || $3!=(dns%2 ? 53 : port)) bad=1
        next
    }
    if (dns<2 || $4!=56 || length($6)!=96 || $6!~/^[0-9a-f]+$/) bad=1
    if (++observations==1) {
        if ($2!=41923 || $3!=123 || $6!="23000000000000000000000000000000000000000000000000000000000000000000000000000000" token) bad=1
        request=$1
    } else {
        if ($2!=123 || $3!=41923 || "x" substr($6,49,16)!="x" token) bad=1
        if (profile=="observed") {
            if (substr($6,1,4)!="2408" || substr($6,25,8)!="7f7f0101") bad=1
        } else if (profile=="alarm") {
            if (substr($6,1,4)!="e400" || substr($6,25,24)!="000000000000000000000000") bad=1
        } else bad=1
        response=$1
        received=substr($6,65,16)
        sent=substr($6,81,16)
        if ("x" received=="x0000000000000000" || "x" sent=="x0000000000000000") bad=1
    }
}
END {
    if (bad || records!=6 || dns!=6 || observations!=(token=="none" ? 0 : 2)) exit 1
    if (token=="none") exit 0
    print request,response,received,sent
}
