# Connect all clients before sending any requests. Two clients use
# local slot one in different decoder groups. Queue their request tails
# in reverse group order, then deliver interleaved responses.
function submit(flow,    request) {
    request="GET /" flow " HTTP/1.1\r\nHost: example.invalid\r\n\r\n"
    write_packet(flow,0,24,request)
}

function queue_tail(flow,    request) {
    request="GET /" flow " HTTP/1.1\r\nHost: example.invalid\r\n\r\n"
    sequence[flow,0]+=4
    write_packet(flow,0,24,substr(request,5))
}

function complete(flow,    next_byte) {
    next_byte=sequence[flow,0]
    sequence[flow,0]=1001
    write_packet(flow,0,24,"GET ")
    sequence[flow,0]=next_byte
}

BEGIN {
    for (flow=1; flow<=connections; flow++) connect(flow)
    if (reorder) {
        queue_tail(connections)
        queue_tail(1)
        if (pending) exit
        complete(1)
        complete(connections)
    }
    for (flow=1; flow<=connections; flow++) {
        if (!reorder || (flow!=connections && flow!=1)) submit(flow)
    }
    for (flow=connections; flow>=1; flow--) {
        write_packet(flow,1,25,"HTTP/1.1 204 No Content\r\n\r\n")
        write_packet(flow,0,17,"")
    }
}
