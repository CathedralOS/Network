# The fixture uses decimal microseconds with epoch offset zero.
if .time.resolution != 6 or .time.offset_seconds != "0" then error("timestamp") else . end |
(.fields | map({key: .name, value: (.value | tonumber)}) | from_entries) as $f |
[.packet, (.time.ticks | tonumber) * 1000, .original, .captured,
 $f["eth.type"], $f["ipv4.src"], $f["ipv4.dst"], $f["ipv4.length"],
 $f["ipv4.ttl"], $f["ipv4.protocol"], $f["ipv4.checksum"],
 $f["ipv4.checksum_valid"], $f["ipv4.fragment_offset"],
 $f["udp.src_port"], $f["udp.dst_port"], $f["udp.length"], $f["udp.checksum"],
 (if $f["udp.checksum_status"] == 2 then 1
  elif $f["udp.checksum_status"] == 4 then 2
  else error("unexpected UDP checksum status") end),
 $f["dns.id"], $f["dns.flags"], $f["dns.questions"], $f["dns.answers"],
 $f["dns.qtype"], $f["dns.qclass"], $f["dns.answer.type"], $f["dns.answer.ttl"],
 $f["dns.answer.a"]]
