# The two offline peer fixtures each contain a single TCP connection.
# Preserve HEADERS provenance across CONTINUATION, even when TShark
# exports authority and path on different packets.
def each_field: if type == "array" then .[] else . end;
def frames:
  .[] | ._source.layers as $packet |
  $packet.http2 | each_field | .["http2.stream"] | each_field |
  select(.["http2.streamid"] and .["http2.streamid"]!="0") |
  {
    packet:$packet.frame["frame.number"],
    server:($packet.tcp["tcp.srcport"]=="38082"),
    stream:.["http2.streamid"],
    kind:.["http2.type"],
    authority:([.["http2.header"] | each_field | .["http2.headers.authority"] // empty][0]),
    path:([.["http2.header"] | each_field | .["http2.headers.path"] // empty][0])
  };
foreach frames as $frame ({};
  if ($frame.server|not) and ($frame.kind=="1" or $frame.kind=="9")
  then .[$frame.stream] |= {
    packet:(.packet // $frame.packet),
    authority:(.authority // $frame.authority),
    path:(.path // $frame.path)
  }
  else . end;
  select(($frame.server and ($frame.kind=="0" or $frame.kind=="1")) or $frame.kind=="3") |
  .[$frame.stream] |
  [$frame.packet,$frame.stream,$frame.kind,.packet,.authority,.path] | @tsv
)
