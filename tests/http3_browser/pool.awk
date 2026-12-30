# Eleven GETs across six application submissions, then five isolated
# short scopes and the peer that retires after accepting one request.
{
    request++
    check(NF == 6 && $3 == "GET", "pooled method")
    check($5 == (request == 17 ? 307 : 200), "pooled status")
    check((FILENAME == "pool-end.log") == (request == 18), "retiring peer")
    if (request == 1) port = $1
    if (request <= 11) check(port == $1, "pooled UDP port")
    child = request >= 2 && request <= 11
    path = child ? (request % 2 == 0 ? "first" : "second") : "start"
    if (request == 17) path = "redirect"
    if (request == 18) path = "retire"
    check($4 == "/pool/" path, "pooled path")
    check($6 == (child || request == 17 ? "id=known" : "-"), "pool credential scope")
    if (debug) {
        expected = sprintf("id:0x%x", child ? (request - 1) * 4 : request == 17 ? 4 : 0)
        check(received["*" $2] == expected, "pooled stream ID")
        stream_parent = parent["*" $2]
        if (expected == "id:0x0") {
            check(++opened[stream_parent] == 1, "fresh pool")
            session = stream_parent
        }
        check(session && session == stream_parent, "pool connection")
        if (request == 18) check(goaway["*" $2], "pool retirement")
        print stream_parent, expected, $4
    }
}
END {
    check(request == 18, "pooled request count")
    exit failed
}
