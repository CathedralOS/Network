# The first eight requests must use one connection. Later calls start on
# stream zero, including the final peer that sends a GOAWAY.
BEGIN { split("first next third 4 5 6 7 8 omit redirect slow retire", paths) }
{
    page++
    check(NF == 6 && $3 == "GET", "GET method")
    check($4 == "/page/" paths[page], "ordered path")
    check($5 == (page == 10 ? 302 : 200), "status")
    cookie = page == 1 || page == 9 || page == 12 ? "-" : page == 2 ? "a=yes" : "a=next"
    check($6 == cookie, "credential state")
    check((FILENAME == "retire.log") == (page == 12), "peer identity")
    if (page == 1) port = $1
    if (page <= 8) check($1 == port, "UDP port")
    if (debug) {
        expected = sprintf("id:0x%x", page <= 8 ? (page - 1) * 4 : 0)
        check(received["*" $2] == expected, "stream ID")
        stream_parent = parent["*" $2]
        if (page == 1) session = stream_parent
        if (page <= 8) check(session && session == stream_parent, "shared QUIC connection")
        if (expected == "id:0x0") check(++opened[stream_parent] == 1, "fresh connection")
        if (page == 12) check(goaway["*" $2], "GOAWAY on last peer")
        print stream_parent, expected, $4
    }
}
END {
    check(page == 12, "request count")
    exit failed
}
