# The first two questions share a completion packet. Use serial as the
# logical ID and also check that TShark linked each reply to that packet.
def hex:
  reduce (ascii_downcase | ltrimstr("0x") | split("")[]) as $d
    (0; . * 16 + ("0123456789abcdef" | index($d) // error("invalid hex")));

def reference:
  [.[] | ._source.layers as $f | range(0; $f["dns.id"] | length) as $i |
    [($f["frame.number"][0] | tonumber), ($f["dns.length"][$i] | tonumber),
     ($f["dns.id"][$i] | hex), ($f["dns.flags"][$i] | hex),
     ($f["dns.count.queries"][$i] | tonumber), ($f["dns.count.answers"][$i] | tonumber),
     ($f["dns.qry.type"][$i] | tonumber), ($f["dns.qry.class"][$i] | hex),
     (($f["dns.response_to"][$i] // 0) | tonumber)]];

def observations:
  [ .[] | select(.kind=="tcp_dns") ] | sort_by(.serial) as $items |
  [$items[] | [.ready_packet,.payload,.id,.flags,.questions,.answers,.qtype,.qclass,
    (if .request == 0 then 0 else $items[.request-1].ready_packet end)]];

($tshark[0] | reference) as $expected |
($expected|length)==4 and observations==$expected and
all($tshark[0][]._source.layers; .["ip.checksum.status"]==["1"] and .["tcp.checksum.status"]==["1"]) and
([.[]|select(.kind=="tcp_dns")|[.serial,.request,.outcome,.start_packet,.end_packet]] ==
 [[1,0,"query",3,4],[2,0,"query",4,4],[3,2,"matched",5,5],[4,1,"matched",5,6]]) and
all(.[]; (.hex == null) and (.name == null) and
  (.kind!="application_end" or (.consumed==.available and .status=="fin")) and
  (.kind!="tcp_dns" or (.header==2 and .length==.payload+2 and .history_lost==false)))
