# Compare one frame at a time. TShark 4.4.19 links a raw ACK of zero
# correctly but omits both flags on the immediately repeated block.
# Report that difference separately. Require every other flag to agree.
function fail(reason) {
    print "frame " NR ": " reason > "/dev/stderr"
    failed = 1
    exit 1
}
BEGIN {
    final_frame = 3 + 2 * blocks + (blocks == 3 ? 2 : 3)
}
{
    if ((getline row < reference) != 1 || split(row, peer) != 8 || NF != 6)
        fail("missing row or column")
    if (peer[7] != 1 || peer[8] != 1)
        fail("invalid or missing IP or TCP checksum")
    if ($1 != NR || peer[1] != NR || $2 != peer[2] || $3 != peer[3] || $4 != peer[4])
        fail("sequence, acknowledgment or frame link differs")
    zero_ack_repeat = NR == 6 || NR == 262151
    expected = zero_ack_repeat || NR == final_frame ? "1" : ""
    if ($5 != expected || $6 != expected)
        fail("unexpected Network retransmission flags")
    if (zero_ack_repeat && (previous_ack != 0 || previous_link != NR - 2 || $2 != 4294934528))
        fail("missing zero acknowledgment or wrong repeated sequence")
    if (zero_ack_repeat && peer[5] == "" && peer[6] == "")
        print "TShark omitted the repeat after ACK zero at frame " NR
    else if (peer[5] != expected || peer[6] != expected)
        fail("unexpected TShark retransmission flags")
    previous_ack = $3
    previous_link = $4
}
END {
    if (!failed && (NR != final_frame || (getline row < reference) != 0))
        fail("wrong row count")
}
