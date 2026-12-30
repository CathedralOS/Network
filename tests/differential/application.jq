# The fixture delivers complete messages in sequence order. Its final
# contributing TCP byte and TShark's dissection record therefore agree.
def reference:
  [.[] | ._source.layers as $f | ($f["frame.number"][0]|tonumber) as $packet |
    if $f["http.request.method"] then [$packet,"request",$f["http.request.method"][0]]
    elif $f["http.response.code"] then [$packet,"response",($f["http.response.code"][0]|tonumber)]
    elif $f["websocket.opcode"] then
      range(0;$f["websocket.opcode"]|length) as $i |
      [$packet,"websocket",($f["websocket.opcode"][$i]|tonumber),($f["websocket.payload_length"][$i]|tonumber)]
    elif $f["tls.record.content_type"] then
      range(0;$f["tls.record.content_type"]|length) as $i |
      [$packet,"tls",($f["tls.record.content_type"][$i]|tonumber),($f["tls.record.length"][$i]|tonumber)]
    else empty end];
def observations:
  [.[] |
    if .kind=="http" and .method then [.end_packet,"request",.method]
    elif .kind=="http" then [.end_packet,"response",.status_code]
    elif .kind=="websocket" then [.end_packet,"websocket",.opcode,.payload]
    elif .kind=="tls" then [.end_packet,"tls",.content_type,.payload]
    else empty end] | sort_by(.[0]);
($tshark[0]|reference) as $expected |
($expected|length)==8 and observations==$expected and
all(.[]; (.hex == null) and (.kind!="application_end" or .consumed==.available))
