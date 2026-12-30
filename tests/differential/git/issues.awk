# The server's version line takes 14 bytes. A failure in a later
# line must keep its own boundary, even if both start in the same frame.
BEGIN {
    version="000eversion 2\n"
    connect(1)
    write_packet(1,1,24,version "00")
    write_packet(1,1,24,"zz")
    connect(2)
    write_packet(2,1,24,version "00000005")
    write_packet(2,1,17,"")
    connect(3)
    write_packet(3,1,25,version "00")
    connect(4)
    write_packet(4,1,24,"000eversion 1\n")
    # No FIN. Include in the partial count without attributing a fault.
    connect(5)
    write_packet(5,1,24,"00")
}
