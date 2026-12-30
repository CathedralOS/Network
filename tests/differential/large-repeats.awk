# A repeated, extended response crosses two old segments. The exact
# shared-history boundary falls between 30 and 31 unrelated sends.
BEGIN {
    connect(1)
    request = "GET /large HTTP/1.1\r\nHost: sample.test\r\n\r\n"
    write_packet(1, 0, 24, request)
    body = "x"
    for (step = 0; step < 13; ++step)
        body = body body
    first = "HTTP/1.1 200 OK\r\nContent-Length: 8192\r\n\r\n" substr(body, 1, 4500)
    second = substr(body, 4501, 500)
    write_packet(1, 1, 24, first)
    write_packet(1, 1, 24, second)
    for (extra = 0; extra < pressure; ++extra) {
        flow = extra + 2
        connect(flow)
        write_packet(flow, 0, 24, request)
    }
    sequence[1,1] -= length(first) + length(second)
    if (damage == "old")
        first = "A" substr(first, 2)
    if (damage == "tail")
        second = substr(second, 1, length(second) - 1) "!"
    write_packet(1, 1, 24, first second substr(body, 5001))
    write_packet(1, 0, 17, "")
    write_packet(1, 1, 17, "")
}
