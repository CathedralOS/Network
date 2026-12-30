# A frame can contain several responses, DATA or trailing sections.
# Preserve order within that frame and require a final status pseudo-field.
def each_field: if type == "array" then .[] else . end;
.[] | ._source.layers as $packet |
$packet.http2 | each_field | .["http2.stream"] | each_field |
select(.["http2.time"] and .["http2.request_in"]) |
select(any(.["http2.header"] | each_field; (.["http2.headers.status"] // "0" | tonumber) >= 200)) |
[$packet.frame["frame.number"], .["http2.streamid"], .["http2.request_in"], .["http2.time"]] | @tsv
