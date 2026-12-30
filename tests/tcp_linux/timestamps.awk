# Inspect two full TCP conversations using raw sequence and TS values.
# The first 524-byte active segment was dropped at Linux INPUT, after
# capture. It must be retransmitted once with a newer TSval.
BEGIN {
    FS="\t"
    modulo=4294967296
    active=49161; passive=49162; listener=18181; client=18182
    peer[active]=listener; peer[listener]=active
    peer[passive]=client; peer[client]=passive
    for (offset=0;offset<1313;offset++) {
        outgoing=offset==0 ? 1 : offset==524 ? 2 : offset==1048 ? 3 : offset==1312 ? 4 : 0
        incoming=offset==0 ? 5 : offset==1312 ? 6 : 0
        body[active]=body[active] sprintf("%02x",outgoing)
        body[passive]=body[passive] sprintf("%02x",incoming)
    }
    body[listener]=body[active]
    body[client]=body[passive]
}
NR==1 {next}
{
    source=$2; destination=$3; sequence=$4; ack=$5; flags=$6
    stamp=$9; echo=$10; bytes=length($12)/2
    if (NF!=12 || !(source in peer) || destination!=peer[source] || $7!=2) bad=1
    if (stamp=="" || echo=="" || $8<32 || $8>60 || bytes>524) bad=1
    if ((source in last) && (stamp+modulo-last[source])%modulo>=2147483648) bad=1
    last[source]=stamp
    observed[source,stamp]=1
    if (flags==2) {
        if ((source!=active && source!=client) || echo!=0 || ack!=0) bad=1
    } else if (!observed[destination,echo]) bad=1
    if (flags==2 || flags==18) {
        if (syn[source] || bytes) bad=1
        if (flags==18 && ((source!=passive && source!=listener) || !syn[destination] || ack!=base[destination])) bad=1
        syn[source]=$1
        base[source]=(sequence+1)%modulo
        if (source==active && (stamp!=4294967295 || sequence!=4294967280)) bad=1
        if (source==passive && (stamp!=0 || sequence!=700)) bad=1
        next
    }
    if (!syn[source] || !syn[destination] || (flags!=16 && flags!=17 && flags!=24 && flags!=25)) bad=1
    if (source==listener && $11!="") {
        if ($11!=509 || ack!=base[active]) bad=1
        sacks++
    }
    if (bytes) {
        offset=(sequence+modulo-base[source])%modulo
        if (offset+bytes>1313 || ("x" substr(body[source],2*offset+1,2*bytes))!=("x" $12)) bad=1
        if (source==active && offset==0) {
            if (bytes!=524 || stamp>=14000) bad=1
            if (++attempts==1) {first=$1; original=stamp}
            else {
                if (stamp<=original || !sacks) bad=1
                retry=$1
            }
        }
        for (position=offset;position<offset+bytes;position++) {
            if (seen[source,position]++) {
                if (source!=active || position>=524) bad=1
                repeated++
            } else unique[source]++
        }
    }
    if (flags%2) {
        if ((sequence+bytes)%modulo!=(base[source]+1313)%modulo) bad=1
        if (fin[source]) {
            # Linux can resend a bare FIN before the Omega task runs.
            if (bytes || confirmed[source] || (source!=client && source!=listener)) bad=1
            repeated_fin++
        } else fin[source]=$1
    }
    if (fin[destination] && ack==(base[destination]+1314)%modulo) confirmed[destination]=$1
}
END {
    for (port in peer) if (unique[port]!=1313 || !fin[port] || !confirmed[port]) bad=1
    if (attempts!=2 || repeated!=524 || !sacks || !(first<retry && retry<fin[active])) bad=1
    if (!bad) print "TCP timestamps, first send",first,"retry",retry,"SACK reports",sacks,"unique",4*1313,"repeated",repeated,"Linux FIN repeats",repeated_fin+0
    exit bad
}
