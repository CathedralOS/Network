# nginx's access-log $connection is per HTTP/3 request. In debug mode
# correlate those request numbers with the receive stream IDs.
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
    if ($6 == "http3" && $7 == "send" && $8 == "goaway" && $9 == 4) goaway[$5] = 1
    next
}

function check(condition, message) {
    if (!condition) {
        print "unexpected HTTP/3 evidence", message, $0 > "/dev/stderr"
        failed = 1
    }
}
