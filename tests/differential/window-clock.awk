# Read a known Ethernet DNS packet as decimal byte values. Wrap it in
# capture clocks chosen to expose accidental nanosecond rounding.
function octet(value) { return sprintf("%c", value % 256) }
function le16(value) { return octet(value) octet(int(value / 256)) }
function le32(value) { return le16(value) le16(int(value / 65536)) }
function block(kind,body,    size) {
    size = 12 + length(body)
    printf "%s", le32(kind) le32(size) body le32(size)
}
function section() {
    block(168627466,le32(439041101) le16(1) le16(0) le32(4294967295) le32(4294967295))
}
function interface_clock(resolution) {
    block(1,le16(1) le16(0) le32(65535) le16(9) le16(1) le32(resolution) le32(0))
}
function event(device,ticks) {
    block(6,le32(device) le32(0) le32(ticks) le32(72) le32(72) packet)
}
{for(column=1;column<=NF;column++) packet = packet octet($column)}
END {
    if (length(packet) != 72) exit 1
    section()
    interface_clock(138)
    if (count) {
        for (number = count; number > 0; number--) event(0,number)
        exit
    }
    interface_clock(160)
    interface_clock(12)
    event(0,2048)
    event(0,1945)
    event(0,1946)
    event(0,2150)
    event(0,2252)
    event(0,2151)
    event(0,2112)
    event(0,2048)
    event(1,10000000)
    block(3,le32(72) packet)
    event(1,100)
    event(1,104)
    event(1,105)
    event(2,1000)
    event(2,2000)
    event(2,2001)
    section()
    interface_clock(138)
    event(0,2048)
}
