# Frame clocks and clear-header rows come from independent TShark/awk
# extraction. Summarize in capture order without assuming a frame holds
# just one long header, or associating conflicts by UDP flow alone.
BEGIN { FS = OFS = "\t" }
NR==FNR {
    split($2,stamp,".")
    if (!epoch) epoch=stamp[1]
    time[$1]=(stamp[1]-epoch)*1000000+substr(stamp[2]"000000",1,6)
    next
}
$12!="" {
    packet=$1
    number=$12
    if (!(number in opening)) {
        order[count++]=number
        opening[number]=$13
        version[number]=$6
        stream[number]=$2
        status[number]="unanswered"
    }
    headers[number]++
    if (packet!=last[number]) packets[number]++
    last[number]=packet
    last_position[number]=$4
    if ($11) {
        sent[number]+=$8
        if ($7==1) {
            if (initials[number]) {
                delay=time[packet]-previous[number]
                if (delay<0) exit 1
                if (!gaps[number] || delay<low[number]) low[number]=delay
                if (!gaps[number] || delay>high[number]) high[number]=delay
                gaps[number]++
            }
            previous[number]=time[packet]
            initials[number]++
        }
    } else {
        received[number]+=$8
        if ($16!="") {
            status[number]="server_initial"
            response[number]=packet
            elapsed[number]=$16
        }
        if ($17!="") {
            status[number]="server_handshake"
            hello[number]=packet
            handshake[number]=$17
        }
    }
}
END {
    for (attempt=0;attempt<count;attempt++) {
        number=order[attempt]
        print number,stream[number],version[number],opening[number],status[number],response[number],elapsed[number],hello[number],handshake[number],last[number],last_position[number],headers[number],packets[number],sent[number],received[number]+0,initials[number],gaps[number]+0,low[number],high[number]
    }
}
