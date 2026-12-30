# cache.txt independently checks every path, condition and cookie.
# Record the expected length of each pooled sequence by its first GET.
BEGIN {
    lengths[54] = lengths[56] = lengths[66] = lengths[68] = lengths[71] = 2
    lengths[60] = 4
    lengths[84] = 6
    lengths[74] = lengths[77] = 3
}
{
    request++
    check(NF == 6 && $3 == "GET", "cache method")
    if (request > last) {
        first = request
        last = first + (lengths[first] ? lengths[first] - 1 : 0)
        port = $1
    }
    check($1 == port, "shared cache group socket")
    if (debug) {
        expected = sprintf("id:0x%x", (request-first)*4)
        check(received["*" $2] == expected, "cache stream ID")
        stream_parent = parent["*" $2]
        if (request == first) {
            session = stream_parent
            check(++opened[session] == 1, "fresh cache group connection")
        }
        check(session && session == stream_parent, "cache connection")
        if (request == 82 || request == 83 || request == 90) check(goaway["*" $2], "cache GOAWAY")
        print stream_parent, expected, $4
    }
}
END {
    check(request == 90, "cache request count")
    exit failed
}
