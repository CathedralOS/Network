# Shared raw-IP packet assembly for controlled HTTP and TLS joins.
function packet(time, source, destination, protocol, content,    ip, offset, part) {
    ip = sprintf("4500%04x0000400040%02x0000%s%s", 20 + length(content)/2, protocol, source, destination) content
    printf "00:%02d:%02d.%06d ", int(time/60000000), int(time/1000000) % 60, time % 1000000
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
    header = sprintf("%04x%04x%08x%08x50%02x400000000000",reverse ? service : port, reverse ? port : service, seq, ack, flags)
    packet(time,reverse ? server : client,reverse ? client : server,6,header bytes)
}
