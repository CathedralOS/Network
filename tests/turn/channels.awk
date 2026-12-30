# Each route uses identical IDs. Require independent request and response
# links and check the actual bytes delivered in each direction.
function require(ok) {
    if (!ok) {
        print "Unexpected channel evidence on frame " NR ": " $0 > "/dev/stderr"
        exit 1
    }
}
{
    require(NF == 12 && NR == $1)
    stage = (NR - 1) % 20 + 1
    route = int((NR - 1) / 20)
    client = 30636 + 2 * route
    require($2 == (stage % 2 ? client : 30635) && $3 == (stage % 2 ? 30635 : client))
    if (stage == 11 || stage == 15) {
        require($4 == "0x0009" && $5 == "0x4001" && $6 == "")
        require($8 == (route == 1 || route == 2 ? "0x02" : "0x01") && $9 == 30637)
        require($11 == NR + 1 && $12 == "")
    } else if (stage == 12 || stage == 16) {
        require($4 == "0x0109" && $11 == "" && $12 == NR - 1)
    } else if (stage == 13 || stage == 17) {
        require($4 == "" && $6 == "0x4001" && $7 == 7 && $10 == "400100076368616e6e656c")
    } else if (stage == 14 || stage == 18) {
        require($4 == "" && $6 == "0x4001" && $7 == 5 && $10 == "400100057265706c79")
    } else {
        require($5 == "" && $6 == "")
    }
}
END { if (NR != 80) exit 1 }
