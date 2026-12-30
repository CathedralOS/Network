# Keep TShark's unpadded DATA bytes per HTTP/2 stream and direction.
# Unrelated requests and empty END_STREAM frames have no payload here.
BEGIN { FS = "\t" }
{
    if (($1 != 38086) != client) next
    frames = split($2, types, ",")
    streams = split($3, ids, ",")
    count = split($4, data, ",")
    if (frames != streams) exit 1
    body = 0
    for (position = 1; position <= frames; position++) {
        if (types[position] != "0") continue
        body++
        if (ids[position] != stream || data[body] == "<MISSING>") continue
        if (body > count || data[body] !~ /^[0-9a-f]+$/ || length(data[body]) % 2) exit 1
        bytes = bytes data[body]
    }
}
END {
    if (!length(bytes)) exit 1
    printf "000000"
    for (offset = 1; offset <= length(bytes); offset += 2)
        printf " %s", substr(bytes, offset, 2)
    print ""
}
