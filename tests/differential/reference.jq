# Interpret a hex sequence using two decimal limbs so 64-bit addresses
# never have to pass through a floating-point representation.
def hex:
  reduce (ascii_downcase | split("")[]) as $d
    ([0,0];
      ("0123456789abcdef" | index($d) // error("hex digit")) as $n |
      (.[1]*16+$n) as $lo |
      [.[0]*16+($lo/1000000000|floor), $lo%1000000000]) |
  if .[0] == 0 then .[1] | tostring
  else (.[0] | tostring) + (("000000000"+(.[1] | tostring))[-9:]) end;

def normalize($name):
  if . == "True" then "1"
  elif . == "False" then "0"
  elif $name == "stun.cookie" then hex
  elif $name == "stun.id.high" then .[:8] | hex
  elif $name == "stun.id.low" then .[8:] | hex
  elif $name | startswith("stun.mapped.ipv6.") then
    # RFC 5769 section 2.3 has eight nonzero groups. TShark formats the
    # decoded address while the raw spans still contain the XOR encoding.
    split(":") | if length != 8 then error("expected eight IPv6 groups") else . end |
    map(("0000"+.)[-4:]) | join("") |
    if $name | endswith(".high") then .[:16] else .[16:] end | hex
  elif $name == "ntp.poll_raw" or $name == "ntp.precision_raw" then hex
  elif $name == "tcp.options.sack_permitted" and . == "0402" then "1"
  elif $name | endswith(".checksum_status") then
    # TShark bad, good, unverified, absent -> Omega status codes.
    ({"0":"3","1":"2","2":"4","3":"1"}[.] // error("checksum status"))
  elif $name | endswith(".fragment_offset") then (tonumber * 8 | tostring)
  elif startswith("0x") then .[2:] | hex
  elif contains(".") then
    reduce (split(".")[] | tonumber) as $b (0; . * 256 + $b) | tostring
  elif contains(":") then
    gsub(":";"") |
    if $name | endswith(".high") then .[:16]
    elif $name | endswith(".low") then .[16:]
    else . end | hex
  else . end;

($schema | split("\n") | map(select(length>0) | split("\t"))) as $rows |
.[] | ._source.layers as $f |
{
  packet: ($f["frame.number"][0] | tonumber),
  nanoseconds: ($f["frame.time_epoch"][0] | sub("\\."; "") | tonumber),
  original: ($f["frame.len"][0] | tonumber),
  captured: ($f["frame.cap_len"][0] | tonumber),
  fields: (reduce $rows[] as [$name,$source] ({};
    [($source | split(",")[]) as $key | $f[$key][]? | normalize($name)] as $values |
    if ($values | length) == 0 then .
    elif $name == "eth.type" then .[$name] = [$values[-1]]
    # The Packet Too Big fixture quotes a second IPv6 base header.
    elif $name | startswith("icmp.quote.") then
      if ($f["icmpv6.mtu"] | not) then .
      elif ($values|length)!=2 then error("missing quoted IPv6 header")
      elif $name=="icmp.quote.length" then .[$name]=[($values[1]|tonumber|.+40|tostring)]
      elif $name=="icmp.quote.status" then .[$name]=[if ($values[0]|tonumber)>=48+($values[1]|tonumber) then "1" else "2" end]
      else .[$name]=[$values[1]] end
    elif $f["icmpv6.mtu"] and ($name | startswith("ipv6.")) then .[$name] = [$values[0]]
    else .[$name] = $values end))
}
