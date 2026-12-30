# Four packets. The SYN timestamp is later than the SYN-ACK timestamp.
# Each closing segment also completes a message.
BEGIN {
    if (pressure) {
        for (flow=1;flow<=4097;flow++) write_packet(flow,0,2,"")
        exit
    }
    packet=9
    sequence[1,0]=200
    sequence[1,1]=900
    write_packet(1,0,2,"")
    packet=0
    write_packet(1,1,18,"")
    write_packet(1,0,25,"*1\r\n$4\r\nPING\r\n")
    write_packet(1,1,25,"+PONG\r\n")
}
