# Inspect two full TCP conversations using raw sequence and TS values.
# Compare normal timeout, early repair, original reordering, a lost
# tail and a larger flight with three ordinary duplicate ACKs.
BEGIN {
    FS="\t"
    modulo=4294967296
    active=49161; passive=49162; listener=18181; client=18182
    peer[active]=listener; peer[listener]=active
    peer[passive]=client; peer[client]=passive
    expected[active]=expected[listener]=(profile=="wide" ? 4096 : 1313)
    expected[client]=expected[passive]=1313
    probe=profile=="probe" || profile=="fallback" || profile=="duplicate"
    lost=profile=="tail" || probe ? 1048 : 0
    size=lost ? 265 : 524
    for (offset=0;offset<expected[active];offset++) {
        outgoing=offset==0 ? 1 : offset==524 ? 2 : offset==1048 ? 3 : offset==expected[active]-1 ? 4 : 0
        body[active]=body[active] sprintf("%02x",outgoing)
    }
    for (offset=0;offset<expected[passive];offset++) {
        incoming=offset==0 ? 5 : offset==1312 ? 6 : 0
        body[passive]=body[passive] sprintf("%02x",incoming)
    }
    body[listener]=body[active]
    body[client]=body[passive]
}
NR==1 {next}
{
    source=$2; destination=$3; sequence=$4; ack=$5; flags=$6
    stamp=$9; echo=$10; bytes=length($12)/2
    if (NF!=14 || !(source in peer) || destination!=peer[source] || $7!=2) bad=1
    if (stamp=="" || echo=="" || $8<32 || $8>60 || bytes>524) bad=1
    held=profile=="reorder" && source==active && sequence==base[active] && bytes==524
    if (!held && (source in last) && (stamp+modulo-last[source])%modulo>=2147483648) bad=1
    if (!held) last[source]=stamp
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
    frontier=(ack+modulo-base[destination])%modulo
    if (frontier>expected[destination]+1) bad=1
    if (frontier>acked[destination]) acked[destination]=frontier
    if (profile=="dsack" && source==active && frontier==1313 && flags==16) {
        if (sequence!=1298 || bytes) bad=1
        if ($11=="") {
            if (missing_ack || $8!=32) bad=1
            missing_ack=$1
        } else {
            if (feedback || $8!=44 || $11!=(base[listener]+1048)%modulo || $13!=ack) bad=1
            feedback=$1
        }
    }
    if (source==listener && ack==1298 && !bytes && attempts==1) original_ack=$1
    if (source==listener && profile=="duplicate" && $11!="") {
        if (attempts!=2 || $11!=1033 || $13!=1298 || ack!=1298) bad=1
        duplicate_ack=$1
    } else if (source==listener && $11!="") {
        if ($11!=509 || ack!=base[active]) bad=1
        sacks++
        if ($13==1298 && !complete) {complete=$1; proof_time=$14}
    }
    if (bytes) {
        offset=(sequence+modulo-base[source])%modulo
        if (offset+bytes>expected[source] || ("x" substr(body[source],2*offset+1,2*bytes))!=("x" $12)) bad=1
        if (source==active && offset==lost) {
            if (bytes!=size || stamp>=14000) bad=1
            if (held) {release=$1; released_at=$14; if (stamp>last[active]) bad=1}
            else if (++attempts==1) {first=$1; original=stamp; started=$14}
            else {
                if (stamp<=original) bad=1
                retry=$1
                evidence=sacks
                elapsed=1000*($14-started)
                after_sack=1000*($14-proof_time)
                if (probe && attempts==2) {probe_time=elapsed; probe_packet=$1}
            }
        }
        # Linux can also repeat a segment before its ACK. Count those
        # bytes separately and require a byte-exact original with the
        # same boundaries, flags and still-unacknowledged sequence.
        linux_peer=source==listener || source==client
        copy=sent[source,offset,bytes,flags]++
        if (profile=="dsack" && source==listener && offset==1048) {
            if (bytes!=265 || flags!=24) bad=1
            if (!copy) {tail_data=$1; delivered=$14}
            else {peer_retry=$1; elapsed=1000*($14-delivered)}
        } else if (linux_peer && copy && offset<acked[source]) bad=1
        for (position=offset;position<offset+bytes;position++) {
            if (seen[source,position]++) {
                if (linux_peer && copy) peer_repeated++
                else {
                    if (source!=active || position<lost || position>=lost+size) bad=1
                    repeated++
                }
            } else unique[source]++
        }
    }
    if (flags%2) {
        if ((sequence+bytes)%modulo!=(base[source]+expected[source])%modulo) bad=1
        if (fin[source]) {
            # Linux can resend a bare FIN before the Omega task runs.
            if (bytes || confirmed[source] || (source!=client && source!=listener)) bad=1
            repeated_fin++
        } else fin[source]=$1
    }
    if (fin[destination] && ack==(base[destination]+expected[destination]+1)%modulo) confirmed[destination]=$1
}
END {
    for (port in peer) if (unique[port]!=expected[port] || !fin[port] || !confirmed[port]) bad=1
    if (profile=="dsack") {
        if (attempts!=1 || repeated || sacks || peer_repeated!=265 || !tail_data || elapsed<=0) bad=1
        # Linux may retransmit while the station is still receiving the
        # original flight. The later INPUT drop cannot cause that repeat.
        if (!(tail_data<missing_ack && missing_ack<feedback && tail_data<peer_retry && peer_retry<feedback && feedback<fin[listener])) bad=1
        if (!bad && peer_retry<missing_ack) print "Linux repeated before the dropped ACK reached the TAP"
        first=tail_data
        action=feedback
        if (!bad) print "Linux echo",tail_data,"lost ACK",missing_ack,"Linux repeat",peer_retry,"Omega DSACK",feedback
    } else if (profile=="reorder") {
        elapsed=1000*(released_at-proof_time)
        if (attempts || repeated || !complete || release<=complete || elapsed<7 || elapsed>=40) bad=1
        first=complete
        action=release
    } else {
        expected_copies=profile=="fallback" ? 3 : 2
        if (attempts!=expected_copies || repeated!=size*(expected_copies-1) || !(first<retry && retry<fin[active])) bad=1
        if (probe) {
            if (sacks || probe_time<190 || probe_time>=750) bad=1
            if (profile=="fallback" && (retry<=probe_packet || elapsed<950)) bad=1
            if (profile=="duplicate" && !(first<original_ack && original_ack<probe_packet && probe_packet<duplicate_ack)) bad=1
            if (profile!="duplicate" && original_ack) bad=1
        } else if (profile=="tail") {if (sacks || elapsed<950) bad=1}
        else if (profile=="wide") {if (evidence<3 || elapsed>=750) bad=1}
        else {
            if (!complete || complete>=retry) bad=1
            if (profile=="repair") {if (after_sack<35 || elapsed>=750 || evidence>=3) bad=1}
            else if (profile!="timestamps" || elapsed<950) bad=1
        }
        action=retry
    }
    if (!bad && peer_repeated) print "Linux unacknowledged payload repeats in bytes",peer_repeated
    if (!bad && probe) printf "Tail probe packet %d after %.3f ms, DSACK packet %d\n", probe_packet,probe_time,duplicate_ack
    if (!bad) printf "TCP %s first %d action %d SACK reports %d unique %d repeated %d Linux FIN repeats %d delay_ms %.3f\n", \
        profile,first,action,sacks,2*(expected[active]+expected[passive]),repeated,repeated_fin,elapsed
    exit bad
}
