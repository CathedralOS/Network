# Verify the decoded HTTP/3 body hexdumps from ngtcp2, independently of
# transport frame boundaries. Stream 4 uses a different starting octet.
BEGIN {
    for (i = 0; i < 256; ++i) octet[i] = sprintf("%02x", i)
}
/^http: stream 0x[04] body [0-9]+ bytes/ {
    if (remaining) exit 1
    stream = substr($3, 3) + 0
    remaining = $5
    offset = 0
    next
}
remaining > 0 {
    if ($1 != sprintf("%08x", offset)) exit 1
    width = remaining < 16 ? remaining : 16
    for (i = 0; i < width; ++i) {
        expected = octet[(size[stream] + (stream == 4)) % 256]
        if (length($(i+2)) != 2 || "x" $(i+2) != "x" expected) exit 1
        size[stream]++
    }
    remaining -= width
    offset += width
}
END {
    if (remaining || size[0] != 1048583 || size[4] != 65539) exit 1
    print "Verified decoded POST and PUT bytes", size[0], size[4]
}
