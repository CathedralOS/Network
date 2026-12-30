# The catalog must advertise each text operation on exactly the fields
# it marks as escaped, sensitive output.
def supporting($operator):
  [.[] | select(.operators | index($operator)) | .name] | sort;

([.[] | select(.sensitive and .tsv_encoding == "escaped_bytes") | .name] | sort) as $escaped |
$escaped == [
  "http.host", "http.request.uri.path", "http.response.request_host",
  "http.response.request_path", "http2.headers.authority",
  "http2.headers.path", "http2.response.request_authority",
  "http2.response.request_path", "mqtt.topic", "sse.data", "sse.event", "sse.id",
  "tls.handshake.extensions_server_name", "web.request.authority",
  "web.request.path", "web.response.request_authority",
  "web.response.request_path"
] and
supporting("startswith") == $escaped and
supporting("contains") == $escaped and
supporting("endswith") == $escaped
