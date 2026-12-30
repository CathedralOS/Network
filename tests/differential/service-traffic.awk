# Two opening segments, then one complete PING every microsecond.
# There is no response. The frame clock crosses 256 exact boundaries.
BEGIN {
    connect(1)
    for (request=0; request<32768; request++)
        write_packet(1,0,24,"*1\r\n$4\r\nPING\r\n")
}
