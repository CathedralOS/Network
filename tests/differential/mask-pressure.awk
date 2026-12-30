# Little-endian pcap, raw IPv4. Exhaust the shared address space, reuse
# the first address, then require refusal of one unseen address.
function packet(source) {
    word(1)
    word(0)
    word(20)
    word(20)
    printf "%c%c%c%c%c%c%c%c%c%c%c%c", 69,0,0,20,7,7,0,0,64,1,0,0
    printf "%c%c%c%c%c%c%c%c", 10,0,int(source / 256),source % 256,192,0,2,1
}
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
    for (source = 1; source <= 65534; source++) packet(source)
    packet(1)
    packet(65535)
}
