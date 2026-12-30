# Little-endian pcap containing raw IPv4 UDP Binding requests. Keep
# the endpoints fixed and increment just the first 32 transaction bits.
function word(value) {
    printf "%c%c%c%c", value % 256, int(value / 256) % 256, int(value / 65536) % 256, int(value / 16777216)
}
BEGIN {
    printf "%c%c%c%c", 212,195,178,161
    word(262146)
    word(0)
    word(0)
    word(65535)
    word(101)
    for (request = 1; request <= 8193; request++) {
        word(1)
        word(request)
        word(48)
        word(48)
        printf "%c%c%c%c%c%c%c%c%c%c%c%c", 69,0,0,48,0,0,0,0,64,17,0,0
        printf "%c%c%c%c%c%c%c%c", 192,0,2,1,192,0,2,2
        printf "%c%c%c%c%c%c%c%c", 195,80,13,150,0,28,0,0
        printf "%c%c%c%c%c%c%c%c", 0,1,0,0,33,18,164,66
        word(request)
        word(0)
        word(0)
    }
}
