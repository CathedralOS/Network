# Tree rows must preserve the entire flat report. Child and field spans
# are relative to the frame, all parent links point backwards, and the
# node ranges partition the ordered field array without gaps.
def owns($x; $y):
  $x.offset <= $y.offset and
  $y.offset + ($y.captured // $y.length) <= $x.offset + $x.captured;

def check($row):
  $row.layers as $nodes |
  $row.kind == "tree" and $nodes[0].name == "frame" and
  $nodes[0].captured == $row.captured and $nodes[0].parent == 0 and
  ([$nodes[] | range(.first_field; .first_field + .field_count)] == [range(0; $row.fields|length)]) and
  all($nodes[]; . as $n |
    $nodes[$n.id-1] == $n and ($n.file_offset|tonumber) == $row.offset + $n.offset and
    $n.header <= $n.captured and
    ($n.id == 1 or ($n.parent > 0 and $n.parent < $n.id and owns($nodes[$n.parent-1]; $n))) and
    all($row.fields[$n.first_field:($n.first_field + $n.field_count)][]; owns($n;.)));

# For this corpus TShark groups IPv6 extensions with the base header.
# It reports complete lengths for ARP, DHCP, DNS and ICMP, header sizes
# for the other protocols, and a separate layer for uninterpreted data.
def reference:
  [._source.layers | to_entries[] |
   select(.key|test("^(frame|null|sll|eth|vlan|arp|ip|ipv6|tcp|udp|icmp|icmpv6|dns|dhcp|ntp|stun)_raw$")) |
   (.key | sub("_raw$";"")) as $name |
   (.value | if (.[0]|type) == "array" then .[] else . end) |
   [$name,.[1],.[2]]];

def observed:
  .layers as $nodes |
  [$nodes[] | select(.captured>0 and .name!="ndp" and .name!="icmp.quote" and (.name|test("^(ipv6|dns)\\.")|not)) |
   [({"loop":"null","sll2":"sll","ethernet":"eth","ipv4":"ip"}[.name] // .name),.offset,
    (if .name == "ipv6" then .header + ([$nodes[] | select(.name|startswith("ipv6.")) | .header]|add // 0)
     elif .name|test("^(loop|null|sll|sll2|ethernet|vlan|ipv4|udp|tcp)$") then .header
     else .captured end)]];

if length != ($plain|length) or length != ($raw[0]|length) then error("tree row count") else . end |
all(.[]; . as $row |
  check($row) and (del(.layers,.kind) == $plain[$row.packet-1]) and
  (observed == ($raw[0][$row.packet-1] | reference)))
