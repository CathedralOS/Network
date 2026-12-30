# Derive links from TShark's control types, origin directions, IDs and
# QoS. These two traces have no duplicates or unsolicited acknowledgments.
# Integer times below use the source captures' microsecond resolution.
BEGIN { FS = OFS = "\t" }
{
    packet = $1
    split($2, timestamp, ".")
    if (!epoch) epoch = timestamp[1]
    ticks[packet] = (timestamp[1] - epoch) * 1000000 + substr(timestamp[2] "000000", 1, 6)
    flow = $3
    client = $4 != 19883
    control = $5
    identifier = $6
    qos = $7
    serial[packet] = ++counters[flow,client]
    if (control == 14 || (control == 3 && qos == 0)) next
    if (control == 1 || control == 8 || control == 10 || control == 12 || control == 3) {
        expected = control == 3 ? (qos == 1 ? 4 : 5) : control + 1
        key = flow SUBSEP !client SUBSEP identifier SUBSEP expected
        if (key in origin) exit 1
        origin[key] = previous[key] = packet
        next
    }

    key = flow SUBSEP client SUBSEP identifier SUBSEP control
    if (!(key in origin)) exit 1
    first = origin[key]
    prior = previous[key]
    delete origin[key]
    delete previous[key]
    final = control != 5 && control != 6
    duration = ticks[packet] - ticks[first]
    step = ticks[packet] - ticks[prior]
    print packet, serial[packet], first, serial[first], prior, serial[prior], final, duration, step, sprintf("%.9f", duration / 1000000), sprintf("%.9f", step / 1000000)

    if (!final) {
        key = flow SUBSEP !client SUBSEP identifier SUBSEP (control + 1)
        origin[key] = first
        previous[key] = packet
    }
}
END { for (key in origin) exit 1 }
