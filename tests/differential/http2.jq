# This capture has no frame crossing a packet boundary. Preserve frame
# order within each direction (several frames share a packet).
def hexbyte:
  ascii_downcase | ltrimstr("0x") | explode |
  reduce .[] as $x (0; . * 16 + (if $x >= 97 then $x - 87 else $x - 48 end));
def tshark:
  [$reference[0][]._source.layers as $p |
    range(0; ($p["http2.type"]|length)) as $i |
    ($p["frame.number"][0] | tonumber) as $num |
    [(if $p["tcp.srcport"][0]=="38082" then "b" else "a" end),
     $num, $num, ($p["http2.type"][$i]|tonumber), ($p["http2.flags"][$i]|hexbyte),
     ($p["http2.streamid"][$i]|tonumber), ($p["http2.length"][$i]|tonumber)]]
  | (map(select(.[0]=="a")) + map(select(.[0]=="b")));
map(select(.kind=="http2")) as $frames |
($frames|length)==16 and
($frames | map([.from,.start_packet,.end_packet,.frame_type,.flags,.stream_id,.payload]))==tshark and
($frames | map(select(.frame_type==0 and .end_stream) | [.stream_id,.content_length]))==[[13,5],[15,7]] and
(map(select(.kind=="application_end" and .available==.consumed and .status=="fin"))|length)==2
and
([ $reference[0][]._source.layers | .["http2.headers.method"][]? ] ==
 map(select(.kind=="http2" and .method) | .method)) and
([ $reference[0][]._source.layers | .["http2.headers.status"][]? | tonumber ] ==
 map(select(.kind=="http2" and .status_code) | .status_code)) and
([ $reference[0][]._source.layers | .["http2.header.name"][]? ] | length)==
 (map(select(.kind=="http2") | .field_count // 0) | add) and
(map(select(.hpack=="decoded") | [.field_count,.dynamic_table_bytes])==[[7,154],[7,154],[6,256],[6,256]])
