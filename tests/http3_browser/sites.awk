BEGIN {
    split("depart middle doc?ready style.css back home doc away unknown", paths)
    split("302 307 200 200 302 200 200 302 302", responses)
}
{
    first = FNR == 1 || FNR == 6 || (FNR > 9 && FNR % 2 == 1)
    site = first ? "xn--bcher-kva.fixture.test" : "other.fixture.test"
    path = FNR <= 9 ? paths[FNR] : "cycle"
    status = FNR <= 9 ? responses[FNR] : 302
    check(NF == 11 && $3 == "h3" && $4 == site && $5 == site ":35448", "paired authority")
    check($6 == "/sites/" path && $7 == status, "approved navigation sequence")
    check($8 == "-" && $9 == "-" && $10 == "-" && $11 == "-", "credential omission")
    if (FNR == 3) document_port = $1
    if (FNR == 4) check($1 == document_port, "stylesheet port")
    if (debug) {
        stream_id = FNR == 4 ? "id:0x4" : "id:0x0"
        check(received["*" $2] == stream_id, "stream ID")
        transport = parent["*" $2]
        if (FNR == 3) document_connection = transport
        if (FNR == 4) check(transport == document_connection, "stylesheet connection")
        else check(transport && ++used[transport] == 1, "new connection per navigation hop")
        print transport, stream_id, $4, $6
    }
}
END {
    check(FNR == 15, "navigation and stylesheet request count")
    exit failed
}
