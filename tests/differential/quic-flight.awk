# TShark supplies capture time, datagram order and UDP bytes only. Parse
# the clear long headers independently. Do not inspect protected contents.
BEGIN { FS = OFS = "\t"; hex = "0123456789abcdef" }
function byte(offset, high, low) {
    high=index(hex,substr(data,2*offset+1,1))
    low=index(hex,substr(data,2*offset+2,1))
    if (!high || !low) exit 1
    return 16*(high-1)+low-1
}
function integer(offset, first, result, octet) {
    first=byte(offset)
    width=2^int(first/64)
    result=first%64
    for (octet=1;octet<width;octet++) result=256*result+byte(offset+octet)
    return result
}
routes || $4==port || $5==port {
    split($2,stamp,".")
    if (!epoch) epoch=stamp[1]
    now=(stamp[1]-epoch)*1000000+substr(stamp[2]"000000",1,6)
    frame=$1
    stream=$3
    client=routes ? ($5>=18853 && $5<=18855) : ($5==port)
    if (!(stream in start)) start[stream]=frame
    data=tolower($6)
    gsub(/:/,"",data)
    end=length(data)/2
    ordinal=0
    for (base=0;base<end && byte(base)>=128;base=stop) {
        ordinal++
        code=int(byte(base)/16)%4
        version=substr(data,2*base+3,8)
        if (version=="00000001") { kind=code+1; numeric=1 }
        else if (version=="6b3343cf") { kind=(code?code:4); numeric=1798521807 }
        else exit 1
        dcil=byte(base+5)
        destination=substr(data,2*(base+6)+1,2*dcil)
        scil=byte(base+6+dcil)
        source=substr(data,2*(base+7+dcil)+1,2*scil)
        cursor=base+7+dcil+scil
        if (kind==1) {
            token=integer(cursor)
            cursor+=width+token
        }
        if (kind==4) exit 1
        size=integer(cursor)
        stop=cursor+width+size
        if (stop>end || stop<=base) exit 1

        if (routes) {
            if (ordinal==1) { route_id=destination; route_width=dcil }
            else if (destination!=route_id || dcil!=route_width) exit 1
            continue
        }
        key=stream SUBSEP version SUBSEP (client?source:destination)
        if (!(key in connection)) {
            if (!client || kind!=1) exit 1
            connection[key]=connections+0
            connections++
            initial[key]=frame
            clock[key]=now
            original[key]=destination
        }
        if (!client && !(key in peer)) {
            if (kind!=1) exit 1
            peer[key]=source
        }
        if ((!client && source!=peer[key]) || (client && destination!=original[key] && destination!=peer[key])) {
            print frame, stream, start[stream], ordinal, base, numeric, kind, stop-base, dcil, scil, client,"","","","","",""
            continue
        }
        first=""
        hello=""
        if (!client && !response[key]) { response[key]=frame; first=now-clock[key] }
        if (!client && kind==3 && !handshake[key]) { handshake[key]=frame; hello=now-clock[key] }
        print frame, stream, start[stream], ordinal, base, numeric, kind, stop-base, dcil, scil, client, connection[key], initial[key], response[key], handshake[key], first, hello
    }
    if (routes) {
        # The isolated clients use 16 bytes. The server issues 18.
        tail_size=(base<end && substr(data,2*base+1)~/^0+$/ ? end-base : 0)
        short_header=(base<end && !tail_size)
        if (!ordinal) route_width=(client?18:16)
        if (ordinal && short_header && substr(data,2*base+3,2*route_width)!=route_id) exit 1
        printf "%c%c%c%c%c%c%c%c",int(end/256),end%256,route_width,(ordinal?6:1),ordinal+short_header,short_header,int(tail_size/256),tail_size%256
        for (position=0;position<end;position++) printf "%c",byte(position)
    }
}
