# This fixture consists entirely of one-byte segments in one stream.
# Check the exported provenance against TShark's raw packet evidence.
($reference[0] | map(._source.layers)) as $r |
($observed | map(select(.kind=="conversation"))) as $rows |
($observed | map(select(.kind=="stream"))) as $streams |
($observed | map(select(.kind=="span"))) as $spans |
def sender($r; $c; $s): [$r[] | select((.["tcp.srcport"][0]|tonumber)==$c[$s].port)];
def total($key): map(.[$key][0]|tonumber) | add;
def accounted($c; $s):
  sender($r; $c; $s) as $packets |
  ($packets|length) == $c[$s].packets and
  ($packets|total("frame.len")) == $c[$s].original and
  ($packets|total("frame.cap_len")) == $c[$s].captured and
  ($packets|total("tcp.len")) == $c[$s].payload;
def evidence($c; $span; $packet; $hex):
  $r[$packet-1] as $p |
  ($streams[] | select(.from==$span.from)) as $stream |
  ($p["frame.number"][0]|tonumber) == $packet and
  ($p["tcp.srcport"][0]|tonumber) == $c[$span.from].port and
  ($p["tcp.seq_raw"][0]|tonumber) == ($stream.base+$span.offset) and
  $p["tcp.payload"][0] == $hex;
($r|length) == 5 and all($r[]; .["tcp.stream"] == ["0"] and .["tcp.len"] == ["1"]) and
($rows|length) == 1 and accounted($rows[0]; "a") and accounted($rows[0]; "b") and
($streams | map(.from)) == ["a","b"] and
($spans | map(.status)) == ["data","gap","disputed","data"] and
all($spans[];
  . as $s |
  .length == 1 and
  if .status == "gap" then
    (.hex == null and .packet == 0 and .from == "a") and
    (sender($r; $rows[0]; "a") | all(.[]; (.["tcp.seq_raw"][0]|tonumber) != ($streams[0].base+$s.offset)))
  else
    evidence($rows[0]; .; .packet; .hex) and
    (if .status == "disputed" then evidence($rows[0]; .; .conflict; .alternative)
     else .conflict == 0 and .alternative == null end)
  end)
