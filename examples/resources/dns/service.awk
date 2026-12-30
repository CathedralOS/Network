# Check the profile independently of the guest's DNS and TCP parser.
# UDP is always first. Every other packet has exactly one permitted
# direction and each new grant follows retirement of the previous one.
BEGIN {
    FS = "\t"
    kind = family == 4 ? "0001" : "001c"
    suffix = "056f6d65676107696e76616c696400" kind "0001"
    question = "391701000001000000000000" suffix
    truncated = "391783800001000000000000" suffix
    address = family == 4 ? "00040a00020" : "001020010db800010000000000000000000"
    address = address (mode == "alternate" ? "9" : "2")
    ttl = mode == "expire" ? "00000002" : "0000003c"
    answer = "391785800001000100000000" suffix "c00c" kind "0001" ttl address
    if (mode == "alias")
        answer = "391785800001000200000000" suffix "c00c000500010000003c00100674617267657407696e76616c696400c02b" kind "0001" ttl address
    retry = mode == "fallback" || mode == "alternate" || mode == "truncated"
    web = mode == "direct" || mode == "fallback"
    udp = retry ? truncated : (mode == "wrongid" ? "0001" substr(truncated, 5) : answer)
    dns = mode == "truncated" ? truncated : answer
}
NR == 1 { next }
NR == 2 {
    if ($2 != 41930 || $3 != 53 || $4 != 2 || $5 != question) bad = 1
    query = $1
    next
}
NR == 3 {
    if ($2 != 53 || $3 != 41930 || $4 != 2 || $5 != udp) bad = 1
    reply = $1
    next
}
{
    if ($2 != "" || $8 != 2 || $1 <= reply) bad = 1
    payload = $10
    flags = $9 + 0
}
$6 == 53 || $7 == 53 {
    outgoing = $6 == 41931 && $7 == 53
    if (!retry || reset || (!outgoing && ($6 != 53 || $7 != 41931))) bad = 1
    if (flags == 2 || flags == 18) {
        if (next_byte[outgoing] != "" || payload != "") bad = 1
        if (outgoing ? (flags != 2 || $12 != 0) : (flags != 18 || $12 != next_byte[1])) bad = 1
        next_byte[outgoing] = ($11 + 1) % 4294967296
        if (outgoing) retry_syn = $1
        next
    }
    if (!retry_syn || next_byte[outgoing] != $11 || int(flags/16)%2 != 1) bad = 1
    next_byte[outgoing] = ($11 + length(payload)/2 + flags%2) % 4294967296
    if (flags == 20) {
        if (!outgoing || payload != "" || $12 != next_byte[0] || !tcp_answer) bad = 1
        reset = $1
    } else if (flags != 16 && flags != 17 && flags != 24 && flags != 25) bad = 1
    if (payload != "") {
        if (outgoing) sent = sent payload
        else {
            if (sent != "001f" question) bad = 1
            received = received payload
            tcp_answer = $1
        }
    }
    next
}
{
    outgoing = $6 == 41932 && $7 == 18184
    if (!web || (retry && !reset) || (!outgoing && ($6 != 18184 || $7 != 41932))) bad = 1
    if (flags == 2) {
        if (!outgoing || http_syn || payload != "") bad = 1
        http_syn = $1
    }
    if (!http_syn || int(flags/4)%2) bad = 1
    if (flags%2) {
        finish[outgoing] = $1
        expected[outgoing] = ($11 + length(payload)/2 + 1) % 4294967296
    }
    if (flags == 16 && finish[!outgoing] && $12 == expected[!outgoing]) closed[!outgoing] = $1
}
END {
    if (!query || !reply) bad = 1
    if (retry && (!reset || sent != "001f" question || received != sprintf("%04x",length(dns)/2) dns)) bad = 1
    if (web && (!http_syn || !closed[0] || !closed[1])) bad = 1
    if (bad) exit 1
    print query,reply,retry_syn+0,tcp_answer+0,reset+0,http_syn+0
}
