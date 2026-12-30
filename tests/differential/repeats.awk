# Replay the original checksum-valid segments in a new capture order.
# After duplicate ACKs 7 and 8 repeat segment 6. Repeat it again after
# its cumulative ACK, then duplicate segment 10 without a new peer ACK.
/^# / { packet = $2 }
/^[0-9]/ { segment[packet] = segment[packet] $0 "\n" }
END {
    count = split("1 2 3 4 5 6 7 8 6 9 6 10 10 11 12", order, " ")
    for (position = 1; position <= count; ++position) {
        if (!segment[order[position]]) exit 1
        print segment[order[position]]
    }
}
