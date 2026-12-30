# Derive linked method and final status independently for the single
# connection in the offline transfer fixture. HPACK is decoded by TShark.
def each_field: if type == "array" then .[] else . end;
def frames:
  .[] | ._source.layers as $packet |
  $packet.http2 | each_field | .["http2.stream"] | each_field |
  select(.["http2.streamid"] and .["http2.streamid"]!="0") |
  {
    packet:$packet.frame["frame.number"],
    stream:.["http2.streamid"],
    kind:.["http2.type"],
    method:([.["http2.header"] | each_field | .["http2.headers.method"] // empty][0]),
    status:([.["http2.header"] | each_field | .["http2.headers.status"] // empty][0])
  };
foreach frames as $frame ({};
  if $frame.method then .[$frame.stream].method = $frame.method
  elif ($frame.status // "0" | tonumber)>=200 then .[$frame.stream].status = $frame.status
  else . end;
  select($frame.method==null) |
  .[$frame.stream] |
  [$frame.packet,$frame.stream,$frame.kind,$frame.status,.method,.status] | @tsv
)
