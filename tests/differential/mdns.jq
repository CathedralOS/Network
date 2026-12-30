# TShark projects all resource sections into dns.resp.* in wire order.
def values_for($names): [.fields[] | select(.name as $name | $names | index($name)) | .value];
def record($suffix): values_for(["dns.answer.", "dns.authority.", "dns.additional."] | map(. + $suffix));
def flags: map(if . == "0" then "False" elif . == "1" then "True" else error("not a bit") end);
def classes: map(if . == "1" then "0x0001" else error("expected IN") end);
def ipv4: tonumber |
    [(. / 16777216 | floor), ((. / 65536 | floor) % 256), ((. / 256 | floor) % 256), (. % 256)] | join(".");
def projection:
  {"frame.number":[.packet|tostring], "dns.qry.type":values_for(["dns.qtype"]),
   "dns.qry.class":(values_for(["dns.qclass"])|classes),
   "dns.qry.qu":(values_for(["mdns.qu"])|flags),
   "dns.resp.type":record("type"), "dns.resp.ttl":record("ttl"),
   "dns.resp.class":(record("class")|classes),
   "dns.resp.cache_flush":(values_for(["mdns.cache_flush"])|flags),
   "dns.srv.priority":values_for(["dns.srv.priority"]),
   "dns.srv.weight":values_for(["dns.srv.weight"]),
   "dns.srv.port":values_for(["dns.srv.port"]),
   "dns.txt.length":values_for(["dns.txt.length"]),
   "dns.a":(record("a")|map(ipv4)),
   "dns.aaaa":(if record("aaaa.high")==["2306139568115548160"] and record("aaaa.low")==["5"]
               then ["2001:db8::5"] else [] end)}
  | with_entries(select(.value != []));
length == 4 and all(.[]; .status == "ok") and
map(projection) == ($reference[0] | map(._source.layers)) and
([.[0].layers[]|select(.name=="dns.question")]|length)==2 and
([.[1].layers[]|select(.name=="dns.additional_record")]|length)==3 and
([.[2].layers[]|select(.name=="dns.authority")]|length)==1 and
(.[1]|values_for(["dns.srv.target.length","dns.ptr.target.length"])) == ["6","6"]
