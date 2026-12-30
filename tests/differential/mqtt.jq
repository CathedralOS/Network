# One MQTT control packet per TCP payload in this local Mosquitto sample.
def number($key): (.[$key][0] // null) | if . == null then null else tonumber end;
def reference:
  [$packets[0][]._source.layers |
   (number("frame.number")) as $n |
   [(if number("tcp.srcport") == 19883 then "b" else "a" end),$n,$n,
    number("tcp.len"),number("mqtt.msgtype"),number("mqtt.len"),
    number("mqtt.msgid"),number("mqtt.qos"),number("mqtt.sub.qos"),
    number("mqtt.suback.qos"),number("mqtt.conack.val"),
    (number("mqtt.clientid_len") // number("mqtt.topic_len")),
    (if .["mqtt.msg"] then (.["mqtt.msg"][0]|gsub(":";"")|length)/2 else null end)]]
  | sort_by(.[1]);
map(select(.kind=="mqtt")) as $items |
($items|length)==23 and
($items|map(.type)|unique)==[range(1;15)] and
($items|map([.from,.start_packet,.end_packet,.length,.type,.payload,.id,.qos,
             .first_qos,.first_return_code,.return_code,.name_length,.message_length])
       |sort_by(.[1]))==reference and
($items|map(select(.type==3 and .message_offset+.message_length==.offset+.length))|length)==6 and
(map(select(.kind=="application_end" and .status=="fin" and .consumed==.available))|length)==2
