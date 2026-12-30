# Produce one completed transfer per row from TShark's packet fields.
# The first input disables HTTP/1 body desegmentation to see the packet
# containing the end of the header. The second input retains both bodies.
# The HTTP/2 peer recording contains no padding, trailers or split headers.
BEGIN { FS = OFS = "\t" }
NR == FNR { http_headers[$2] = $1; next }
function completed(version, request, response, status, size) {
    print $1, version, request, request, response, status, size, \
        stamp[response] - stamp[request], stamp[$1] - stamp[request]
}
{
    split($2, epoch, ".")
    stamp[$1] = epoch[1] * 1000000 + substr(epoch[2], 1, 6)
}
$3 == 38080 && $4 != "" && $5 != "" {
    completed(1, $4, http_headers[$4], $5, length($6) / 2)
}
$3 == 38084 && $7 != "" {
    # Each status in this recording belongs to a single request.
    # WINDOW_UPDATE can precede the stream frames in the same packet.
    count = split($7, kind, ",")
    split($8, stream, ",")
    split($9, bytes, ",")
    ends = split($10, end_stream, ",")
    for (part = 1; part <= count; ++part) {
        key = stream[part]
        if (kind[part] == 1 && $11 != "") {
            headers[key] = $1
            status[key] = $11
            request[key] = $12
            body[key] = 0
        }
        if (kind[part] == 0)
            body[key] += bytes[part]
    }
    if (ends && end_stream[ends] == "True")
        completed(2, request[key], headers[key], status[key], body[key])
}
