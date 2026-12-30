function get(path, host) {
    return "GET " path " HTTP/1.1\r\nHost: " host "\r\n\r\n"
}

BEGIN {
    ok = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
    if (scenario == "pipeline") {
        connect(1)
        write_packet(1, 0, 24, get("/A?token=secret", "Echo.TEST") get("/b#fragment", "other.test"))
        write_packet(1, 1, 24, "HTTP/1.1 103 Early Hints\r\n\r\n" ok "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
        write_packet(1, 0, 24, "POST /upload HTTP/1.1\r\nHost: upload.test\r\nContent-Length: 3\r\nExpect: 100-continue\r\n\r\n")
        write_packet(1, 1, 24, "HTTP/1.1 100 Continue\r\n\r\n")
        write_packet(1, 0, 24, "abc")
        write_packet(1, 1, 24, ok)
        write_packet(1, 0, 17, "")
        write_packet(1, 1, 17, "")
    } else if (scenario == "duplicate") {
        connect(1)
        write_packet(1, 0, 24, get("/invalid", "first.test\r\nHost: second.test"))
        write_packet(1, 1, 24, ok)
    } else if (scenario == "overflow" || scenario == "discard" || scenario == "closed") {
        for (flow = 1; flow <= 129; ++flow) {
            connect(flow)
            if (scenario == "closed" && flow == 129) write_packet(flow, 1, 17, "")
            # Long paths must use the shared full-size table.
            write_packet(flow, 0, 24, get(sprintf("/%0300d",flow), "batch.test"))
            if (scenario == "discard") write_packet(flow, 1, 17, "")
        }
        if (scenario != "discard")
            for (flow = 1; flow <= (scenario == "closed" ? 128 : 129); ++flow) write_packet(flow, 1, 24, ok)
        connect(130)
        write_packet(130, 0, 24, get(sprintf("/%0300d",130), "last.test"))
        write_packet(130, 1, 24, ok)
    } else exit 1
}
