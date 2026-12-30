def values($k): [.fields[] | select(.name == $k) | .value];
values("quic.version") as $v |
values("quic.length") as $len |
values("quic.long.packet_type") as $one |
values("quic.long.packet_type_v2") as $two |
range(0; $v|length) as $i |
if $v[$i] == "1" then
  "version=0x00000001 type=" + ({"0":"Initial","2":"Handshake"}[$one[$i]] // error("type"))
elif $v[$i] == "1798521807" then
  "version=0x6b3343cf type=" + ({"1":"Initial","3":"Handshake"}[$two[$i]] // error("type"))
else error("version") end + " len=" + ($len[$i] // error("length"))
