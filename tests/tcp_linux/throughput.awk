BEGIN {
    FS="\t"; modulo=4294967296; base=4294965505
    total=profile ~ /^bulk-/ ? 1048576 : 4096
    link_mss=family==4 ? 1460 : 1440
    mss=profile ~ /-route$/ || profile=="pmtu" ? link_mss : 536
    cap=mss-12
    for (position=0;position<4096;position++) body=body sprintf("%02x",1+position%113)
    body=body body
}
NR==1 { next }
{
    bytes=length($11)/2
    if (NF!=12 || $10!=2 || $9=="" || $7<32 || $7>60) bad=1
    if ($2==49163 && $3==18183) {
        if ($4==2) {
            if (open || $5!=base-1 || $8!=mss || bytes || $6!=0) bad=1
            open=$1
            next
        }
        if (!accepted || ($4!=16 && $4!=17 && $4!=24)) bad=1
        if (bytes) {
            if (closed || $4!=24 || $7!=32 || bytes>cap || sent+bytes>total) bad=1
            offset=($5+modulo-base)%modulo
            if (offset!=sent || ("x" $11)!=("x" substr(body,1+2*(offset%4096),2*bytes))) bad=1
            if (profile=="pmtu" && !oversize) {
                if (bytes!=cap || $1>=quote) bad=1
                oversize=$1
                # This one full segment never reached the sink. Require
                # its original bytes again under the new ceiling.
                cap-=220
                next
            }
            if (profile=="pmtu" && $1<=quote) bad=1
            if (!segments) { first=$12; if (bytes!=cap) bad=1 }
            segments++; sent+=bytes
            if (bytes==cap) full++
        }
        if ($4==17) {
            if (closed || !fin || sent!=total || $5!=(base+total)%modulo || $6!=(peer_base+3)%modulo) bad=1
            closed=$1
        }
    } else if ($2==18183 && $3==49163) {
        if ($4==18) {
            if (!open || accepted || $6!=base || $8!=link_mss || bytes) bad=1
            accepted=$1
            peer_base=($5+1)%modulo
            next
        }
        if (!accepted || ($4!=16 && $4!=17 && $4!=24 && $4!=25)) bad=1
        advance=($6+modulo-base)%modulo
        if (advance>sent+(closed ? 1 : 0) || advance<acked) bad=1
        acked=advance
        if (advance==total && !last) last=$12
        if (bytes) {
            if (reply || $11!="6f6b" || advance!=total || $5!=peer_base) bad=1
            reply=$1
        }
        if ($4%2) {
            if (!reply || ($5+bytes)%modulo!=(peer_base+2)%modulo || advance!=total) bad=1
            # Linux can resend a bare FIN before the next Omega poll.
            # The sender acknowledges the FIN when sending its own.
            if (fin) {
                if (closed || bytes || $4!=17 || $5!=fin_sequence || $6!=fin_ack) bad=1
                repeated_fin++
            } else {fin=$1; fin_sequence=$5; fin_ack=$6}
        }
        if (closed && advance==total+1) confirmed=$1
    } else bad=1
}
END {
    if (profile=="pmtu" && (!oversize || !quote)) bad=1
    if (!accepted || !confirmed || sent!=total || !full || last<=first) bad=1
    if (!bad) printf "IPv%d %s MSS %d payload %d bytes %d segments %d full %d ACK_ms %.3f repeated_FIN %d\n", family,profile,mss,cap,sent,segments,full,(last-first)*1000,repeated_fin
    exit bad
}
