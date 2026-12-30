# Generate offline-only pcap records with raw IPv4/TCP headers, no
# checksum calculations. No live traffic or external hosts are needed.
function octet(value) { return sprintf("%c", value % 256) }
function be16(value) { return octet(int(value / 256)) octet(value) }
function be32(value) { return be16(int(value / 65536)) be16(value) }
function le16(value) { return octet(value) octet(int(value / 256)) }
function le32(value) { return le16(value) le16(int(value / 65536)) }

function write_packet(flow, reverse, flags, data,    size, src, dst, ack, syn) {
    size = 40 + length(data)
    src = reverse ? 38080 : 51000 + flow
    dst = reverse ? 51000 + flow : 38080
    ack = flags == 2 ? 0 : sequence[flow, !reverse]
    syn = flags == 2 || flags == 18
    printf "%s", le32(1700000000) le32(++packet) le32(size) le32(size)
    printf "%s", be16(17664) be16(size) be32(0) be16(16390) be16(0)
    printf "%s", be32(2130706433 + reverse) be32(2130706434 - reverse)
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

function get(path, host) {
    return "GET " path " HTTP/1.1\r\nHost: " host "\r\n\r\n"
}

BEGIN {
    printf "%s", le32(2712847316) le16(2) le16(4) le32(0) le32(0) le32(65535) le32(101)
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
            write_packet(flow, 0, 24, get("/" flow, "batch.test"))
            if (scenario == "discard") write_packet(flow, 1, 17, "")
        }
        if (scenario != "discard")
            for (flow = 1; flow <= (scenario == "closed" ? 128 : 129); ++flow) write_packet(flow, 1, 24, ok)
        connect(130)
        write_packet(130, 0, 24, get("/130", "last.test"))
        write_packet(130, 1, 24, ok)
    } else exit 1
}
