# Both flows use the same service port. The client preface and the
# HTTP/1.1 POST method both start with P and span packet boundaries.
function frame(kind, flags, stream, payload) {
    return octet(0) be16(length(payload)) octet(kind) octet(flags) be32(stream) payload
}
BEGIN {
    settings = frame(4, 0, 0, "")
    preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
    authority = "common.test"
    target = "/same?secret=skip"
    headers = octet(131) octet(134) octet(65) octet(length(authority)) authority octet(68) octet(length(target)) target
    connect(1)
    connect(2)
    write_packet(1, 0, 24, "P")
    write_packet(2, 0, 24, substr(preface, 1, 5))
    write_packet(2, 1, 24, settings)
    write_packet(1, 0, 24, "OST " target " HTTP/1.1\r\nHost: common.test\r\nContent-Length: 0\r\n\r\n")
    write_packet(2, 0, 24, substr(preface, 6, 11))
    write_packet(2, 0, 24, substr(preface, 17) settings frame(1, 1, 1, substr(headers, 1, 3)))
    write_packet(2, 0, 24, frame(9, 4, 1, substr(headers, 4)))
    write_packet(2, 1, 24, frame(1, 4, 1, octet(136)))
    write_packet(1, 1, 24, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
    write_packet(2, 1, 24, frame(0, 1, 1, "body"))
    for (flow = 1; flow <= 2; ++flow) {
        write_packet(flow, 0, 17, "")
        write_packet(flow, 1, 17, "")
    }
    if (stress) {
        # More than the number of active header parsers per protocol.
        # Completed probes must return scratch to the unused decoder.
        for (flow = 3; flow <= 102; ++flow) {
            connect(flow)
            write_packet(flow, 0, 24, "P")
            if (flow % 2) {
                write_packet(flow, 0, 24, substr(preface, 2) settings frame(1, 5, 1, headers))
                write_packet(flow, 1, 24, settings frame(1, 5, 1, octet(136)))
            } else {
                write_packet(flow, 0, 24, "OST /same HTTP/1.1\r\nHost: common.test\r\nContent-Length: 0\r\n\r\n")
                write_packet(flow, 1, 24, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            }
            write_packet(flow, 0, 17, "")
            write_packet(flow, 1, 17, "")
        }
    }
}
