# Place the existing TLS peer's visible handshake records behind
# controlled DNS and TCP openings. Emit raw-IP byte dumps for text2pcap.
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
# Split one ClientHello across two TLS records and three TCP segments.
# Deliberately repeat bytes, include a pure ACK, then unrelated data.
function evidence_case(scenario,    time, payload, wire, prefix, final_seq,repeat_no,early) {
    port = 51000 + ++connections
    server = sprintf("c00002%02x", 7 + connections)
    time = connections * 2000000
    payload = substr(offer,11)
    wire = "1603010014" substr(payload,1,40) "160301" sprintf("%04x",length(payload)/2-20) substr(payload,41)
    prefix = substr(wire,1,68)
    final_seq = 101 + length(wire)/2
    dns(time,fixture,++serial)
    tcp(time+4000,0,2,100,0,"")
    tcp(time+5000,1,18,200,101,"")
    tcp(time+6000,0,16,101,201,"")
    tcp(time+7000,0,24,101,201,prefix)
    if (scenario=="pressure") {
        for (repeat_no=1;repeat_no<=128;repeat_no++) tcp(time+7000+repeat_no,0,24,101,201,prefix)
        return
    }
    if (scenario=="reordered") {
        tcp(time+7100,0,24,160,201,substr(wire,119))
        tcp(time+7200,0,24,135,201,substr(wire,69,50))
        return
    }
    tcp(time+7100,1,16,201,135,"")
    tcp(time+7200,0,24,101,201,scenario=="conflict" ? "15" substr(prefix,3) : prefix)
    tcp(time+7300,0,24,scenario=="control" ? 135 : 126,201,scenario=="control" ? substr(wire,69,50) : substr(wire,51,68))
    tcp(time+7400,0,24,160,201,substr(wire,119))
    tcp(time+7500,0,24,101,201,prefix)
    early = "1703030004feedface"
    tcp(time+7600,0,24,final_seq,201,early)
    if (scenario=="unverified") {
        tcp(time+7700,0,24,final_seq+length(early)/2,201,sprintf("%04100d",0) sprintf("%04100d",0))
        tcp(time+7800,0,24,101,201,prefix)
        return
    }
    tcp(time+8000,1,24,201,final_seq,substr(answer,1,8))
    tcp(time+8100,0,16,final_seq+length(early)/2,205,"")
    tcp(time+8200,1,24,205,final_seq,substr(answer,9))
    tcp(time+8300,1,24,201+length(answer)/2,final_seq,early)
}
BEGIN {
    service=443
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
    if (evidence) {
        evidence_case("split")
        evidence_case("conflict")
        evidence_case("reordered")
        evidence_case("unverified")
        evidence_case("pressure")
        evidence_case("control")
        port++
        tcp(15000000,0,16,101,201,"")
        tcp(15001000,1,16,201,101,"")
        exit
    }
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
