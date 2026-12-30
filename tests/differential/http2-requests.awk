# Exercise the opt-in text budget across 132 independent requests
# with the same stream IDs on three connections. Each connection
# uses a different HPACK dynamic table.
function frame(kind, flags, stream, payload) {
    return octet(0) be16(length(payload)) octet(kind) octet(flags) be32(stream) payload
}
function literal(name, value) { return octet(64 + name) octet(length(value)) value }

BEGIN {
    settings = frame(4, 0, 0, "")
    preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
    get = octet(130) octet(134)
    if (scenario == "upload") {
        connect(1)
        post = octet(131) octet(134) literal(1, "service.test") literal(4, "/upload")
        write_packet(1, 0, 24, preface settings frame(1, 4, 1, post) frame(1, 5, 3, get octet(191) octet(132)))
        write_packet(1, 1, 24, settings frame(1, 5, 3, octet(136)))
        body = frame(0, 0, 1, "streamed body")
        write_packet(1, 0, 24, substr(body, 1, 11))
        write_packet(1, 0, 24, substr(body, 12))
        # The response closes before the request trailers. Retain both
        # directions through their independent END_STREAM frames.
        write_packet(1, 1, 24, frame(1, 1, 1, ""))
        write_packet(1, 1, 24, frame(9, 4, 1, octet(136)))
        write_packet(1, 0, 24, frame(1, 1, 1, ""))
        write_packet(1, 0, 24, frame(9, 4, 1, literal(58, "test")))
        exit
    }
    if (scenario == "batch" || scenario == "history") {
        connect(1)
        write_packet(1, 0, 24, preface settings frame(1, 5, 1, get literal(1, "local") octet(132)))
        write_packet(1, 1, 24, settings frame(1, 4, 1, octet(136)))
        count = scenario == "batch" ? 65 : 64
        copies = scenario == "batch" ? 1 : 1024
        for (part = 1; part <= count; ++part) segment = segment frame(0, 0, 1, "")
        for (copy = 1; copy <= copies; ++copy) write_packet(1, 1, 24, segment)
        write_packet(1, 1, 24, frame(0, 1, 1, ""))
        exit
    }
    if (scenario == "methods") {
        connect(1)
        first = get literal(1, "service.test") literal(4, "/missing?key=secret")
        post = octet(131) octet(134) octet(191) octet(132)
        put = literal(2, "PUT") octet(134) octet(192) octet(132)
        write_packet(1, 0, 24, preface settings frame(1, 5, 1, first) frame(1, 5, 3, post) frame(1, 5, 5, put))
        # 103 is informational. Reset 3 before a final response, but
        # cancel 5 after a 200. Terminate stream 1 on DATA after 404.
        write_packet(1, 1, 24, settings frame(1, 4, 1, literal(8, "103")))
        write_packet(1, 1, 24, frame(1, 4, 1, octet(141)) frame(1, 4, 5, octet(136)))
        write_packet(1, 1, 24, frame(3, 0, 3, be32(8)) frame(0, 1, 1, "missing"))
        write_packet(1, 0, 24, frame(3, 0, 5, be32(8)))
        write_packet(1, 0, 17, "")
        write_packet(1, 1, 17, "")
        exit
    }
    # Reuse authority and path at dynamic table indices 63 and 62.
    indexed = get octet(191) octet(190)
    for (flow = 1; flow <= 3; ++flow) {
        connect(flow)
        first = get literal(1, "peer" flow ".test") literal(4, "/flow/" flow "?private")
        requests = preface settings frame(1, 5, 1, first)
        for (stream = 3; stream <= 87; stream += 2)
            requests = requests frame(1, 5, stream, indexed)
        write_packet(flow, 0, 24, requests)
    }
    for (flow = 3; flow >= 1; --flow) {
        responses = settings
        for (stream = 87; stream >= 1; stream -= 2)
            responses = responses frame(1, 5, stream, octet(136))
        write_packet(flow, 1, 24, responses)
    }
    # The first exchange released its text. Reuse that slot for a
    # new HEADERS split across two segments and a CONTINUATION.
    write_packet(1, 0, 24, substr(frame(1, 1, 89, get), 1, 8))
    write_packet(1, 0, 24, substr(frame(1, 1, 89, get), 9))
    write_packet(1, 0, 24, frame(9, 4, 89, octet(191) octet(190)))
    write_packet(1, 1, 24, frame(1, 5, 89, octet(136)))
}
