# nginx's access-log $connection is per HTTP/3 request. In debug mode
# correlate those request numbers with the receive stream IDs. Check the
# same IDs were all created on the first QUIC connection.
FILENAME == "quic-debug.log" {
    if ($6 == "quic" && $7 == "stream") {
        if ($9 == "create") {
            if ($8 == "id:0x0" && !connection) connection = $5
            owner[$8] = $5
        }
        if ($9 == "recv" && $10 ~ /^len:/) {
            received[$5] = $8
            parent[$5] = owner[$8]
        }
    }
    next
}

function check(condition, message) {
    if (!condition) {
        print "unexpected document evidence", message, $0 > "/dev/stderr"
        failed = 1
    }
}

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
        if (FNR <= 9) check(stream_parent == connection, "single QUIC connection")
        if (expected == "id:0x0") check(++opened[stream_parent] == 1, "new connection for each page")
        print stream_parent, expected, $3
    }
}
END {
    check(FNR == 16, "request count")
    exit failed
}
