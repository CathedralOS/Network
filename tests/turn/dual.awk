# One allocation per (control family, relay family), in fixture order.
BEGIN {
    split("0x0003 0x0113 0x0003 0x0103 0x0004 0x0104 0x0008 0x0108 0x0016 0x0017 0x0004 0x0104", kind, " ")
}
function require(ok) {
    if (!ok) {
        print "Unexpected TURN field on frame " NR ": " $0 > "/dev/stderr"
        exit 1
    }
}
{
    route = int((NR - 1) / 12)
    stage = (NR - 1) % 12 + 1
    client = 30636 + route * 2
    control = route == 1 || route == 3 ? "0x02" : "0x01"
    relay = route == 1 || route == 2 ? "0x02" : "0x01"
    require(NF == 9 && $1 == NR && $4 == kind[stage])
    require($2 == (stage % 2 ? client : 30635) && $3 == (stage % 2 ? 30635 : client))
    if (stage == 1 || stage == 3)
        require($5 == (relay == "0x02" ? relay : ""))
    if (stage == 4) {
        require($5 == relay "," control)
        require(split($8, ports, ",") == 2 && ports[1] >= 40630 && ports[1] <= 40649 && ports[2] == client)
        require($6 == (route == 0 ? "127.0.0.1,127.0.0.1" : route == 1 ? "" : "127.0.0.1"))
        require($7 == (route == 1 ? "::1,::1" : route == 0 ? "" : "::1"))
    }
    if (stage == 7 || stage == 9 || stage == 10) {
        require($5 == relay && $8 == 30637)
        require($6 == (relay == "0x01" ? "127.0.0.1" : "") && $7 == (relay == "0x02" ? "::1" : ""))
    }
    if (stage >= 4 && stage <= 6) require($9 == 600)
    if (stage >= 11) require($9 == "0")
}
END { if (NR != 48) exit 1 }
