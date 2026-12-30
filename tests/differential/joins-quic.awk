# Synthetic clear prefixes for the correlator only. Length-delimited
# bodies and Retry suffixes are placeholders, never transport packets.
function udp(time,reverse,bytes,    header) {
    header=sprintf("%04x%04x%04x0000",reverse?service:port,reverse?port:service,8+length(bytes)/2)
    packet(time,reverse?server:client,reverse?client:server,17,header bytes)
}
function initial(source,destination) {
    return "c00000000102" destination "02" source "000100"
}
function next_flight(source,destination) {
    return "e00000000102" destination "02" source "0100"
}
function retry(source,destination) {
    return "f00000000102" destination "02" source "ab" sprintf("%032d",0)
}
BEGIN {
    client="c0000201"
    server="c0000208"
    resolver="c0000235"
    service=8443
    port=52000
    if (overflow) {
        for (serial=1;serial<=64;serial++) udp(1000*serial,0,initial("cc01","dd01"))
        udp(65000,1,initial("bb01","cc01"))
        exit
    }
    if (pressure) {
        for (serial=1;serial<=10;serial++) udp(1000*serial,0,initial(sprintf("%04x",serial),"dd00"))
        exit
    }
    dns(10000,"0746695874755265",1)
    udp(12000,0,initial("cc01","dd01"))
    udp(13000,1,retry("aa01","cc01"))
    dns(14000,"056f74686572",2)
    udp(16000,0,initial("cc02","dd02"))
    udp(17000,1,retry("aa09","cc01"))
    udp(18000,0,initial("cc01","aa09"))
    udp(19000,0,initial("cc01","aa01"))
    # Keep a short-header suffix after two long headers in the selected frame.
    udp(20000,1,initial("bb02","cc02") next_flight("bb02","cc02") "40dddd")
    udp(21000,1,initial("bb01","cc01") next_flight("bb01","cc01"))
    udp(22000,0,next_flight("cc01","bb01"))
    udp(23000,1,next_flight("bb09","cc01"))
    udp(24000,0,next_flight("cc09","bb01"))
    udp(25000,0,"40ffff")
    # A third attempt on the same tuple sees one expired answer.
    udp(1011000,0,initial("cc03","dd03"))
    # v1 and v2 source and destination IDs collide for Version Negotiation.
    udp(1012000,0,initial("cc04","dd04") "d06b3343cf02dd0402cc04000100")
    udp(1013000,1,"c00000000002cc0402dd0400000001")
    # A new source has neither the prior answer nor the earlier connection.
    client="c0000202"
    udp(1014000,0,next_flight("cc01","bb01"))
    udp(1015000,0,initial("cc01","dd01"))
    udp(1016000,1,initial("bb01","cc01"))
    port=52001
    udp(1017000,0,"40ffff")
    udp(1018000,1,"40dddd")
}
