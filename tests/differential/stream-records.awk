# Generate offline-only pcap records with raw IPv4/TCP headers, no
# checksum calculations. No live traffic or external hosts are needed.
function octet(value) { return sprintf("%c", value % 256) }
function be16(value) { return octet(int(value / 256)) octet(value) }
function be32(value) { return be16(int(value / 65536)) be16(value) }
function le16(value) { return octet(value) octet(int(value / 256)) }
function le32(value) { return le16(value) le16(int(value / 65536)) }

function write_packet(flow, reverse, flags, data,    size, src, dst, ack, syn, client, port) {
    size = 40 + length(data)
    # Advance the client address before the source port can wrap.
    client = 2130706433 + 2 * int(flow / 12000)
    port = 51000 + flow % 12000
    src = reverse ? 38080 : port
    dst = reverse ? port : 38080
    ack = flags == 2 ? 0 : sequence[flow, !reverse]
    syn = flags == 2 || flags == 18
    printf "%s", le32(1700000000) le32(++packet) le32(size) le32(size)
    printf "%s", be16(17664) be16(size) be32(0) be16(16390) be16(0)
    printf "%s", be32(reverse ? 2130706434 : client) be32(reverse ? client : 2130706434)
    printf "%s", be16(src) be16(dst) be32(sequence[flow, reverse]) be32(ack)
    printf "%s", be16(20480 + flags) be16(32768) be32(0) data
    sequence[flow, reverse] += length(data) + syn + (flags % 2)
}

function connect(flow) {
    sequence[flow, 0] = 1000
    sequence[flow, 1] = 2000
    write_packet(flow, 0, 2, "")
    write_packet(flow, 1, 18, "")
}

BEGIN {
    printf "%s", le32(2712847316) le16(2) le16(4) le32(0) le32(0) le32(65535) le32(link_type ? link_type : 101)
}
