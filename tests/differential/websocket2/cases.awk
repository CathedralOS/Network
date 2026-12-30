# Offline-only raw TCP fixture. The client and server HPACK blocks
# use literal fields except the static :scheme, :path and :status.
function frame(kind, flags, stream, payload) {
    return octet(0) be16(length(payload)) octet(kind) octet(flags) be32(stream) payload
}
function literal(name, value) {
    return octet(0) octet(length(name)) name octet(length(value)) value
}
BEGIN {
    settings = frame(4, 0, 0, be16(8) be32(1))
    preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" frame(4, 0, 0, "")
    request = literal(":method", "CONNECT") literal(":protocol", "websocket") octet(134) octet(132)
    request = request literal(":authority", "fixture.test") literal("sec-websocket-version", "13")
    opening = frame(1, 0, 1, substr(request, 1, 13))
    last = frame(9, 4, 1, substr(request, 14))
    reply = frame(1, 4, 1, octet(136))
    text = octet(129) octet(2) "ok"
    connect(1)
    write_packet(1, 0, 24, preface)
    if (scenario == "late-setting")
        write_packet(1, 0, 24, opening)
    write_packet(1, 1, 24, scenario == "no-setting" ? frame(4, 0, 0, "") : settings)
    if (scenario == "pressure") {
        for (stream = 1; stream <= 257; stream += 2)
            write_packet(1, 0, 24, frame(1, 4, stream, request))
        exit
    }
    if (scenario != "late-setting")
        write_packet(1, 0, 24, opening)
    write_packet(1, 0, 24, last)
    if (scenario == "revoked")
        write_packet(1, 1, 24, frame(4, 0, 0, be16(8) be32(0)))
    if (scenario == "extension")
        reply = frame(1, 4, 1, octet(136) literal("sec-websocket-extensions", "permessage-deflate"))
    write_packet(1, 1, 24, reply)
    if (scenario == "reset")
        write_packet(1, 1, 24, frame(3, 0, 1, be32(8)))
    if (scenario == "mask")
        write_packet(1, 0, 24, frame(0, 0, 1, text))
    # A padded DATA frame straddles two TCP segments. Strip the pad
    # length and three pad bytes before feeding the WebSocket reader.
    body = frame(0, 8, 1, octet(3) text "pad")
    write_packet(1, 1, 24, substr(body, 1, 12))
    write_packet(1, 1, 24, substr(body, 13))
    if (scenario == "partial")
        write_packet(1, 1, 24, frame(0, 1, 1, octet(129)))
}
