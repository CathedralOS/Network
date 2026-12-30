# Compare only the first handshake per direction. OpenSSL coalesced
# several later TLS 1.2 messages into the ServerHello packet.
def number:
  if startswith("0x") then
    ascii_downcase | ltrimstr("0x") | explode |
    reduce .[] as $x (0; . * 16 + (if $x >= 97 then $x - 87 else $x - 48 end))
  else tonumber end;
def reference:
  $packets[0][]._source.layers |
  (.["tls.handshake.type"][0]=="1") as $client |
  (.["tls.handshake.extensions.supported_version"] // []) as $versions |
  (.["tls.handshake.extensions_alpn_str"] // []) as $alpn |
  [(.["frame.number"][0]|tonumber), $client,
   (.["tls.handshake.length"][0]|tonumber)+4,
   (.["tls.handshake.version"][0]|number),
   (.["tls.handshake.ciphersuite"]|length), ($alpn|length),
   ($alpn|index("h2")!=null), ($alpn|index("http/1.1")!=null)] +
  (if $client then
     [(.["tls.handshake.extensions_server_name"][0]|length),
      ($versions|index("0x0304")!=null), ($versions|index("0x0303")!=null)]
   else [(.["tls.handshake.ciphersuite"][0]|number), (($versions[0]//"0")|number)] end);
def observed:
  [.hello_end_packet,.client_hello,.hello_length,.hello_legacy_version,.cipher_count,
   .alpn_count,.alpn_h2,.alpn_http11] +
  (if .client_hello then [.sni_length,.offered_tls13,.offered_tls12]
   else [.selected_cipher,(.supported_version//0)] end);
map(select(.hello=="complete")) as $rows |
($rows|length)==4 and ($rows|map(observed))==[reference] and
(all($rows[]; .hello_records==1 and .start_packet==.hello_end_packet)) and
(all(.[]; tostring|contains("fixture.test")|not))
