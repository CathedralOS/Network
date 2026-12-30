FNR == 1 { port = $1 }
{
    check(NF == 5, "field count")
    check($4 == (FNR == 14 ? 302 : FNR == 16 ? 404 : 200), "HTTP status")
    if (FNR >= 2 && FNR <= 9) {
        check($1 == port && $5 == "parent=yes", "shared port and page cookie")
        check($3 ~ /^\/bundle\/style[0-7]$/ && ++seen[$3] == 1, "child path")
        expected = sprintf("id:0x%x", (substr($3, length($3)) + 1) * 4)
    } else {
        path = FNR == 14 ? "/bundle/redirect" : FNR == 15 ? "/bundle/broken" : FNR == 16 ? "/bundle/missing" : "/bundle/doc"
        check($3 == path && $5 == "-", "page path and fresh credentials")
        expected = "id:0x0"
    }
    if (debug) {
        check(received["*" $2] == expected, "stream ID")
        stream_parent = parent["*" $2]
        if (FNR == 1) connection = stream_parent
        if (FNR <= 9) check(connection && stream_parent == connection, "single QUIC connection")
        if (expected == "id:0x0") check(++opened[stream_parent] == 1, "new connection for each page")
        print stream_parent, expected, $3
    }
}
END {
    check(FNR == 16, "request count")
    exit failed
}
