# Offline PCAP records for stream-records.awk. Each packet has a checked
# transport checksum. IPv6 carries Hop-by-Hop options before Fragment.
function checksum(bytes,    total,byte_index) {
    if (length(bytes) % 2) bytes = bytes octet(0)
    for (byte_index = 1; byte_index <= length(bytes); byte_index += 2)
        total += 256 * values[substr(bytes,byte_index,1)] + values[substr(bytes,byte_index+1,1)]
    while (total >= 65536) total = int(total / 65536) + (total % 65536)
    return 65535 - total
}

function addresses(reverse,    client,server) {
    client = family == 4 ? be32(3221225985) : be32(536939960) be32(0) be32(0) be32(1)
    server = family == 4 ? be32(3221225986) : be32(536939960) be32(0) be32(0) be32(2)
    return reverse ? server client : client server
}

function checked(protocol,reverse,prefix,suffix,    size,pseudo) {
    size = length(prefix) + 2 + length(suffix)
    pseudo = addresses(reverse) (family == 4 ? be16(protocol) be16(size) : be32(size) be32(protocol))
    return prefix be16(checksum(pseudo prefix be16(0) suffix)) suffix
}

function tcp(reverse,seq,ack,flags,data,    ports) {
    ports = reverse ? be16(38080) be16(51000) : be16(51000) be16(38080)
    return checked(6,reverse,ports be32(seq) be32(ack) be16(20480 + flags) be16(32768),be16(0) data)
}

function datagram(    question) {
    question = be16(4660) be16(256) be16(1) be32(0) be16(0) octet(7) "example" octet(4) "test" octet(0) be16(1) be16(1)
    return checked(17,0,be16(52000) be16(53) be16(8 + length(question)),question)
}

function part(protocol,reverse,identity,payload,offset,size,    more,bytes,header,flags,extension,source,destination,record,copy_number) {
    more = offset + size < length(payload)
    bytes = substr(payload,offset + 1,size)
    if (family == 4) {
        flags = int(offset / 8) + 8192 * more
        header = be16(17664) be16(20 + length(bytes)) be16(identity) be16(flags) be16(16384 + protocol)
        bytes = header be16(checksum(header be16(0) addresses(reverse))) addresses(reverse) bytes
    } else {
        if (more || offset) {
            extension = be16(11264) be16(0) be32(0) be16(256 * protocol) be16(offset + more) be32(identity)
            protocol = 0
        }
        bytes = be32(1610612736) be16(length(extension) + length(bytes)) octet(protocol) octet(64) addresses(reverse) extension bytes
    }
    if (tag) {
        source = be32(0) be16(reverse ? 2 : 1)
        destination = be32(0) be16(reverse ? 1 : 2)
        bytes = destination source be16(33024) be16(tag) be16(family == 4 ? 2048 : 34525) bytes
    }
    record = le32(1700000000) le32(++packet) le32(length(bytes)) le32(length(bytes)) bytes
    printf "%s", record
    if (scenario == "repeat" && packet == 1)
        for (copy_number = 0; copy_number < repeats; copy_number++) printf "%s", record
}

# Boundary workload, intentionally much larger than routine DNS traffic.
# A valid EDNS Padding option extends the UDP segment to the largest
# encodable IPv4/IPv6 datagram including the unfragmentable headers.
function padded_query(    length_limit,question,padding,suffix) {
    length_limit = family == 4 ? 65515 : 65527
    question = be16(4660) be16(256) be16(1) be32(0) be16(1) octet(7) "example" octet(4) "test" octet(0) be16(1) be16(1)
    padding = length_limit - 8 - length(question) - 15
    suffix = octet(0) be16(41) be16(1232) be32(0) be16(padding+4) be16(12) be16(padding)
    return checked(17,0,be16(52000) be16(53) be16(length_limit),question suffix zeroes(padding))
}

function zeroes(size,    result) {
    result = octet(0)
    while (length(result)<size) result = result result
    return substr(result,1,size)
}

# Last fragment arrives first. Every non-final piece is an integral
# multiple of eight bytes, including at the 64-fragment boundary.
function reversed(protocol,identity,payload,size,    position) {
    position = int((length(payload)-1) / size) * size
    for (; position >= 0; position -= size)
        part(protocol,0,identity,payload,position,size)
}

BEGIN {
    for (value = 0; value < 256; value++) values[octet(value)] = value
    dns = datagram()
    if (scenario == "large" || scenario == "spans") {
        reversed(17,14,padded_query(),scenario == "large" ? 1024 : 1016)
        if (scenario == "spans") exit
        part(6,0,15,tcp(0,1000,0,2,""),0,20)
        part(6,1,16,tcp(1,2000,1001,18,""),0,20)
        request = "POST /upload HTTP/1.1\r\nHost: example.test\r\nContent-Length: 6144\r\n\r\n" sprintf("%6144s","")
        reversed(6,17,tcp(0,1001,2001,24,request),1024)
        exit
    }
    if (scenario == "repeat") {
        part(17,0,15,dns,0,16)
        part(17,0,15,dns,16,32)
        exit
    }
    if (scenario == "duplicates") {
        part(17,0,15,dns,0,16)
        part(17,0,15,dns,16,32)
        # Repeat the identity after completion, then repeat a physical
        # fragment while this new datagram is still open.
        part(17,0,15,dns,16,32)
        part(17,0,15,dns,16,32)
        part(17,0,15,dns,0,16)
        exit
    }
    if (scenario == "overlap") {
        part(17,0,20,dns,0,24)
        part(17,0,20,dns,16,32)
        part(17,0,20,dns,24,32)
        exit
    }
    if (scenario == "pressure") {
        part(17,0,11,dns,0,16)
        part(17,0,12,dns,0,16)
        part(17,0,13,dns,0,16)
        part(17,0,12,dns,16,32)
        exit
    }
    if (scenario == "tagged") {
        tag = 10
        part(17,0,11,dns,0,16)
        tag = 20
        part(17,0,11,dns,16,32)
        part(17,0,11,dns,0,16)
        tag = 10
        part(17,0,11,dns,16,32)
        exit
    }
    request = "GET /fragments HTTP/1.1\r\nHost: example.test\r\n\r\n"
    response = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
    early = tcp(0,1001,2001,24,substr(request,1,16))
    late = tcp(0,1017,2001,24,substr(request,17))
    reply = tcp(1,2001,1001+length(request),24,response)
    if (scenario == "visible") {
        part(6,0,5,early,24,16)
        part(6,0,5,early,0,24)
        part(6,0,4,late,0,24)
        part(6,0,4,late,24,48)
        part(6,1,6,reply,0,32)
        part(6,1,6,reply,32,64)
        exit
    }
    part(6,0,1,tcp(0,1000,0,2,""),0,20)
    part(6,1,2,tcp(1,2000,1001,18,""),0,20)
    part(17,0,3,dns,16,32)
    part(6,0,4,late,0,24)
    part(6,0,4,late,24,48)
    part(6,0,5,early,24,16)
    part(17,0,3,dns,0,16)
    if (scenario == "missing") exit
    part(6,0,5,early,0,24)
    part(6,1,6,reply,0,32)
    part(6,1,6,reply,32,64)
}
