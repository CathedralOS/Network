# Independent reference for the guest's short, microsecond-resolution
# TShark table. Check all pairs, including events earlier in the file.
BEGIN { FS=OFS="\t" }
{
    packet[NR] = $1
    split($2,stamp,".")
    ticks[NR] = stamp[1] * 1000000 + substr(stamp[2],1,6)
    # A TCP DNS message or an HTTP request.
    matched[NR] = ($4 != "" && $5 != "") || $6 != ""
}
END {
    for (event = 1; event <= NR; event++) {
        best = 0
        distance = radius + 1
        for (anchor = 1; anchor <= NR; anchor++) if (matched[anchor]) {
            delta = ticks[event] - ticks[anchor]
            magnitude = delta < 0 ? -delta : delta
            if (magnitude < distance || (magnitude == distance && ticks[anchor] < ticks[best])) {
                best = anchor
                distance = magnitude
            }
        }
        if (matched[event]) best = event
        if (best && distance <= radius) print packet[event],matched[event],packet[best],ticks[event]-ticks[best],6
    }
}
