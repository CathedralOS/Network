# Header completion, body completion and interim responses use
# distinct packets. The last response has a regressing clock.
BEGIN {
    connect(1)
    write_packet(1, 0, 24, "POST /split?token=secret HTTP/1.1\r\nHost: common.test\r\n")
    write_packet(1, 0, 24, "Content-Length: 4\r\n\r\nx")
    write_packet(1, 1, 24, "HTTP/1.1 100 Continue\r\n\r\n")
    write_packet(1, 0, 24, "yz!")
    write_packet(1, 1, 24, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok")
    write_packet(1, 1, 24, "\r\n0\r\n\r\n")
    write_packet(1, 0, 24, "GET /two HTTP/1.1\r\nHost: common.test\r\n\r\n")
    write_packet(1, 1, 24, "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n")
    packet = 4
    write_packet(1, 1, 17, "b")
    write_packet(1, 0, 17, "")
}
