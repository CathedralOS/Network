# Observe a complete selected transfer before any later error.
BEGIN {
    connect(1)
    request = "GET /only HTTP/1.1\r\nHost: sample.test\r\n\r\n"
    reply = "HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nverified"
    write_packet(1, 0, 24, request)
    write_packet(1, 1, 24, reply)
    if (scenario == "bad-chunk" || scenario == "short") {
        write_packet(1, 0, 24, request)
        if (scenario == "bad-chunk")
            write_packet(1, 1, 24, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx!!0\r\n\r\n")
        else
            write_packet(1, 1, 24, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nx")
    }
    if (scenario == "repeat" || scenario == "conflict") {
        sequence[1,1] -= length(reply)
        if (scenario == "conflict")
            sub(/verified$/, "disputed", reply)
        write_packet(1, 1, 24, reply)
    }
    if (scenario == "limit") {
        # A complete 65th exchange cannot fit the catalog.
        for (extra = 0; extra < 64; ++extra) {
            write_packet(1, 0, 24, request)
            write_packet(1, 1, 24, reply)
        }
    }
    if (scenario == "fixed" || scenario == "chunked" || scenario == "close" || scenario == "late-error") {
        write_packet(1, 0, 24, request)
        if (scenario == "fixed")
            write_packet(1, 1, 24, "HTTP/1.1 200 OK\r\nContent-Length: 1048576\r\n\r\n")
        else if (scenario == "close")
            write_packet(1, 1, 24, "HTTP/1.1 200 OK\r\n\r\n")
        else
            write_packet(1, 1, 24, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n100001\r\n")
        part = "x"
        for (step = 0; step < 14; ++step)
            part = part part
        for (segment = 0; segment < 64; ++segment)
            write_packet(1, 1, 24, part)
        if (scenario == "close")
            write_packet(1, 1, 24, "!")
        if (scenario == "chunked" || scenario == "late-error") {
            write_packet(1, 1, 24, "!\r")
            write_packet(1, 1, 24, (scenario == "late-error" ? "X" : "\n") "0\r\nX-Test: pa")
            write_packet(1, 1, 24, "ss\r\n\r\n")
        }
    }
    write_packet(1, 0, 17, "")
    if (scenario != "open")
        write_packet(1, 1, 17, "")
}
