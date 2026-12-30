# An invalid HPACK index split across two frames. The earlier stream
# completes independently. No request target belongs in diagnostic JSON.
function frame(kind, flags, stream, payload) {
    return octet(0) be16(length(payload)) octet(kind) octet(flags) be32(stream) payload
}
BEGIN {
    settings = frame(4, 0, 0, "")
    preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
    authority = "sample.test"
    target = "/secret?token=private"
    headers = octet(130) octet(134) octet(65) octet(length(authority)) authority octet(68) octet(length(target)) target
    connect(1)
    write_packet(1, 0, 24, preface settings frame(1, 5, 1, headers))
    write_packet(1, 1, 24, settings frame(1, 5, 1, octet(136)))
    write_packet(1, 0, 24, frame(1, 1, 3, headers))
    write_packet(1, 0, 24, frame(9, 4, 3, octet(128)))
    write_packet(1, 0, 17, "")
    write_packet(1, 1, 17, "")
}
