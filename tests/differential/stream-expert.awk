# Each connection tests one visibility boundary. No shared peer state.
BEGIN {
    connect(1)
    if (protocol == "dns") {
        # One complete but malformed question. Then a length prefix
        # shorter than twelve in this very packet ends framing.
        question = be16(45257) be16(256) be16(1) be16(0) be16(0) be16(0)
        write_packet(1, 0, 24, octet(0))
        write_packet(1, 0, 24, octet(length(question)) question be16(11))
    } else {
        alert = octet(21) be16(771) be16(2) octet(2) octet(70)
        # Record one ends in the same segment where the next record
        # starts with an impossible length. It cannot donate its fields.
        write_packet(1, 1, 24, substr(alert, 1, 5))
        write_packet(1, 1, 24, substr(alert, 6) octet(22) be16(771) be16(18433))
        connect(2)
        write_packet(2, 0, 24, octet(22) be16(771) be16(6) octet(1))
        write_packet(2, 0, 17, "")
        connect(3)
        write_packet(3, 0, 24, octet(22) be16(771) be16(6) octet(1))
        connect(4)
        write_packet(4, 1, 24, octet(21) be16(771) be16(2) octet(3) octet(70))
        connect(5)
        write_packet(5, 0, 24, octet(22) be16(771) be16(4) octet(1) octet(0) be16(0))
    }
}
