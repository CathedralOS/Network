# Synthetic origins and proxy endpoints. Include credentials, query
# strings and cookies solely to prove that no summary echoes them.
function hex(text,    cursor, result) {
    for (cursor=1;cursor<=length(text);cursor++) result=result sprintf("%02x",ascii[substr(text,cursor,1)])
    return result
}
function exchange(scenario,    time, request, reply, first, last, repeat_no, hints, body) {
    port = 51000 + ++connections
    server = sprintf("c00002%02x", 7 + connections)
    time = connections * 2000000
    dns(time,fixture,++serial)
    tcp(time+4000,0,2,100,0,"")
    tcp(time+5000,1,18,200,101,"")
    tcp(time+6000,0,16,101,201,"")
    request = "GET /path?token=secret HTTP/1.1\r\nHost: fixture.test:8080\r\n"
    if (scenario=="proxy") request = "CONNECT private.test:443 HTTP/1.1\r\nHost: private.test:443\r\n"
    if (scenario=="doh") request = "POST /dns-query HTTP/1.1\r\nHost: fixture.test\r\nContent-Type: application/dns-message\r\nContent-Length: 100\r\n"
    if (scenario=="invalid") request = request "Host: duplicate.test\r\n"
    request = hex(request "Authorization: Bearer confidential\r\nCookie: hidden\r\n\r\n")
    last = 101 + length(request)/2
    tcp(time+7000,0,24,101,201,substr(request,1,40))
    if (scenario=="partial") return
    tcp(time+7100,0,24,101,201,scenario=="conflict" ? "00" substr(request,3,38) : substr(request,1,40))
    tcp(time+8000,0,24,121,201,substr(request,41))
    if (scenario=="silent") return
    if (scenario=="doh") {
        # Deliberately opaque data. Only the DNS media types are evidence.
        tcp(time+8100,0,24,last,201,sprintf("%0200d",0))
        last += 100
    }
    hints = "HTTP/1.1 103 Early Hints\r\n\r\n"
    reply = "HTTP/1.1 200 OK\r\nSet-Cookie: private\r\nContent-Length: 1000\r\n\r\n"
    if (scenario=="proxy") reply = "HTTP/1.1 200 Connection Established\r\n\r\n"
    if (scenario=="doh") reply = "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: 128\r\n\r\n"
    if (scenario=="switch") reply = "HTTP/1.1 101 Switching Protocols\r\n\r\n"
    if (scenario=="pressure") for (repeat_no=1;repeat_no<=9;repeat_no++) reply = hints reply
    first = hex(scenario=="interim" ? hints hints : "")
    reply = hex(reply)
    tcp(time+9000,1,24,201,last,first substr(reply,1,30))
    tcp(time+9500,0,16,last,216+length(first)/2,"")
    tcp(time+11000,1,24,216+length(first)/2,last,substr(reply,31))
    body = hex("body or tunneled bytes")
    tcp(time+12000,1,24,201+length(first reply)/2,last,body)
}
BEGIN {
    for (octet=1;octet<128;octet++) ascii[sprintf("%c",octet)]=octet
    service=8080
    client="c0000201"
    resolver="c0000235"
    fixture="0746695874755265"
    if (pressure) {
        for (peer=1;peer<=65;peer++) exchange("partial")
        exit
    }
    exchange("direct")
    exchange("interim")
    exchange("doh")
    exchange("proxy")
    exchange("switch")
    exchange("partial")
    exchange("silent")
    exchange("invalid")
    exchange("conflict")
    exchange("pressure")
}
