# Independent raw TCP test vectors. Seal the same HTTP request after
# filling a gap, disputing an overlap or exhausting the shared queue.
function send_at(offset, flags, payload) {
    sequence[1,0]=1001+offset
    write_packet(1,0,flags,payload)
}
BEGIN {
    request="GET / HTTP/1.1\r\nHost: example.invalid\r\nX-Tail: "
    target=(mode=="pressure" ? 130 : 129)
    while(length(request)<target-4) request=request "x"
    request=request "\r\n\r\n"
    reply="HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
    connect(1)
    if (mode=="resident") {
        # All 128 slots hold full-size IPv4 payloads at EOF.
        payload="x"
        while (length(payload)<65495) payload=payload payload
        payload=substr(payload,1,65495)
        for (slot=0;slot<128;slot++) send_at(1+slot*65495,24,payload)
        exit
    }
    if (mode=="reuse") {
        command="*1\r\n$4\r\nPING\r\n"
        for (ordinal=0;ordinal<4096;ordinal++) {
            offset=ordinal*length(command)
            send_at(offset+1,24,substr(command,2))
            send_at(offset,24,"*")
        }
        exit
    }
    if (mode=="full" || mode=="pressure") {
        for (offset=length(request)-1;offset>=1;offset--)
            send_at(offset,offset==length(request)-1 ? 25 : 24,substr(request,offset+1,1))
        send_at(0,24,"G")
    } else {
        send_at(12,25,substr(request,13))
        if (mode=="pending") exit
        if (mode=="reset") { write_packet(1,1,4,""); exit }
        if (mode=="held") send_at(12,25,"?" substr(request,14))
        if (mode=="disputed") send_at(0,24,substr(request,1,12) "?")
        if (mode=="fin") send_at(length(request),24,"?")
        if (mode=="duplicate") send_at(12,25,substr(request,13))
        if (mode=="covered") send_at(0,25,request)
        else send_at(0,24,substr(request,1,14))
        if (mode=="late") send_at(12,25,"?" substr(request,14))
    }
    sequence[1,0]=1001+length(request)+1
    write_packet(1,1,25,reply)
}
