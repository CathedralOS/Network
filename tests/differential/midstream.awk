# Offline TCP evidence starting after the SYNs. No sender preamble.
function send_at(start, flags, bytes) {
    sequence[0,0] = start
    write_packet(0,0,flags,bytes)
}

BEGIN {
    sequence[0,1] = 2049
    request = "GET /visible?secret=test HTTP/1.1\r\nHost: local.test\r\n\r\n"
    first = substr(request,1,5)
    next_part = substr(request,6,18)
    last = substr(request,24)
    if (scenario == "alert") {
        send_at(400,24,octet(21) be16(771) be16(2) octet(2) octet(40))
    } else if (scenario == "bad-dns") {
        # Correct length around an impossible question count followed
        # by a valid one. Never scan ahead after the invalid boundary.
        header = be16(0) be16(256) be16(1) be32(0) be16(0)
        send_at(400,24,be16(12) header be16(17) header octet(0) be16(1) be16(1))
    } else if (scenario == "bad-http") {
        send_at(400,24,"partial header\r\n\r\n" request)
    } else if (scenario == "truncated") {
        send_at(400,24,first)
    } else if (scenario == "no-ack") {
        send_at(400,8,request)
    } else if (scenario == "partial") {
        send_at(400,24,first)
    } else if (scenario == "many") {
        for (flow = 0; flow < 4097; flow++) {
            sequence[flow,0] = 1
            sequence[flow,1] = 21
            write_packet(flow,0,24,request)
        }
        for (flow = 4096; flow >= 0; flow--)
            write_packet(flow,1,24,"HTTP/1.1 204 No Content\r\n\r\n")
    } else {
        send_at(400,16,"")
        send_at(400,24,first)
        send_at(423,24,last)
        if (scenario == "missing") exit
        if (scenario == "disputed") send_at(423,24,"X" substr(last,2))
        send_at(405,24,next_part)
        send_at(400,24,first)
        if (scenario == "conflict") send_at(400,24,"GET X")
        if (scenario == "earlier") send_at(399,24,"?")
        write_packet(0,1,24,"HTTP/1.1 204 No Content\r\n\r\n")
    }
}
