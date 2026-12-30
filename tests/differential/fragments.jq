# Compare on-wire fragment metadata without allowing the reference to
# reassemble across capture interfaces or VLANs.
def number:
  if . == null then null
  elif . == "True" then 1
  elif . == "False" then 0
  elif startswith("0x") then
    reduce (.[2:] | ascii_downcase | split("")[]) as $d (0; . * 16 + ("0123456789abcdef" | index($d)))
  else tonumber end;
def field($name): ([.fields[] | select(.name == $name) | .value][0] | number);
def metadata:
  ($wire[0] | map(._source.layers)) as $source |
  ($records | length) == 13 and ($source | length) == 13 and
  all($records[];
    $source[.packet-1] as $f |
    (field("ipv4.id") // field("ipv6.fragment_id")) == (($f["ip.id"][0] // $f["ipv6.fraghdr.ident"][0]) | number)
    and (field("ipv4.flags.mf") // field("ipv6.fragment_more")) == (($f["ip.flags.mf"][0] // $f["ipv6.fraghdr.more"][0]) | number)
    and (field("ipv4.fragment_offset") // field("ipv6.fragment_offset")) == (($f["ip.frag_offset"][0] // $f["ipv6.fraghdr.offset"][0]) | number * 8)
    and field("ipv6.destination.length") == ($f["ipv6.dstopts.len_oct"][0] | number));

# editcap retained just this pair. Source spans must cover the right
# original packets in payload order. The output keeps original frame IDs.
($pair[0][1]._source.layers) as $f |
([$first,$last]) as $ids |
([.[] | select(.kind == "fragment_source" and .packet == $last)] | sort_by(.offset)) as $sources |
([.[] | select(.kind == "reassembled" and .packet == $last)][0]) as $d |
metadata and ([.[] | select(.kind == "reassembled") | .packet] == [4,6,8])
and ([$sources[].source] == [($f["ip.fragment"] // $f["ipv6.fragment"])[] | $ids[tonumber-1]])
and ([$sources[].length]|add) == $d.received
and $d.received == (($f["ip.reassembled.length"][0] // $f["ipv6.reassembled.length"][0])|number)
and ($d | field("udp.src_port")) == ($f["udp.srcport"][0] | number)
and ($d | field("udp.dst_port")) == ($f["udp.dstport"][0] | number)
and ($d | field("udp.checksum_status")) == 2 and ($f["udp.checksum.status"][0] | number) == 1
and ($d | field("dns.id")) == ($f["dns.id"][0] | number)
and ($d | field("dns.qtype")) == ($f["dns.qry.type"][0] | number)
