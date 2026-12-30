# Place the existing TLS peer's visible handshake records behind
# controlled DNS and TCP openings. Emit raw-IP byte dumps for text2pcap.
function packet(time, source, destination, protocol, content,    ip, offset, part) {
    ip = sprintf("4500%04x0000400040%02x0000%s%s", 20 + length(content)/2, protocol, source, destination) content
    printf "00:00:%02d.%06d ", int(time/1000000), time % 1000000
    for (offset=0; offset < length(ip); offset+=32) {
        printf "%04x", offset/2
        for (part=0; part<32 && offset+part<length(ip); part+=2) printf " %s", substr(ip,offset+part+1,2)
        print ""
    }
    print ""
}
function dns(time, name, serial,    request, response, question) {
    question = name "04746573740000010001"
    request = sprintf("%04x01000001000000000000",serial) question
    response = sprintf("%04x81800001000100000000",serial) question "c00c00010001000000010004" server
    packet(time, client, resolver,17,sprintf("%04x0035%04x0000",50000+serial,8+length(request)/2) request)
    packet(time+1000, resolver,client,17,sprintf("0035%04x%04x0000",50000+serial,8+length(response)/2) response)
}
function tcp(time, reverse, flags, seq, ack, bytes,    header) {
    header = sprintf("%04x%04x%08x%08x50%02x400000000000",reverse ? 443 : port, reverse ? port : 443, seq, ack, flags)
    packet(time,reverse ? server : client,reverse ? client : server,6,header bytes)
}
function exchange(scenario,    time, destination, next_client, server_data) {
    port = 51000 + ++connections
    server = sprintf("c00002%02x", 7 + connections)
    time = connections * 2000000
    if (scenario != "missing") dns(time, scenario=="different" ? other : fixture, ++serial)
    if (scenario == "shared") dns(time+2000,other,++serial)
    if (scenario == "multiple") dns(time+2000,fixture,++serial)
    if (scenario == "expired") time += 1000001
    tcp(time+4000,0,2,100,0,"")
    tcp(time+5000,1,18,200,101,"")
    tcp(time+6000,0,16,101,201,"")
    tcp(time+7000,0,24,101,201,substr(offer,1,68))
    if (scenario=="partial") return
    tcp(time+9000,0,24,scenario=="gap" ? 136 : 135,201,substr(offer,69))
    if (scenario=="silent") return
    next_client = 101 + length(offer)/2
    server_data = scenario=="fatal" ? alert : answer
    tcp(time+10000,1,24,201,next_client,substr(server_data,1,8))
    tcp(time+(scenario=="reversed" ? 8000 : 14000),1,24,205,next_client,substr(server_data,9))
}
BEGIN {
    FS="\t"
    client="c0000201"
    resolver="c0000235"
    fixture="0746695874755265"
    other="056f74686572"
}
$1==6 { alert=$2 }
$1==24 { offer=$2 }
$1==26 { answer=$2 }
END {
    if (!alert || !offer || !answer) exit 1
    if (pressure) {
        server = "c0000208"
        for (peer=1;peer<=65;peer++) {
            port = 51000 + peer
            tcp(1000*peer,0,2,100,0,"")
            tcp(1000*peer+1,1,18,200,101,"")
            tcp(1000*peer+2,0,16,101,201,"")
            tcp(1000*peer+3,0,24,101,201,peer == 65 ? offer : substr(offer,1,68))
        }
        exit
    }
    exchange("complete")
    exchange("different")
    exchange("shared")
    exchange("multiple")
    exchange("expired")
    exchange("missing")
    exchange("partial")
    exchange("gap")
    exchange("silent")
    exchange("fatal")
    exchange("reversed")
}
