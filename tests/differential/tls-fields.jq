# Every TLS field is a TSV column, including the opt-in server name.
[.[] | select(.scope == "tls")] as $tls |
all($tls[]; .tsv == true) and
([$tls[].name] | sort) == ([
    "tls.response_to", "tls.time", "tls.time_ticks", "tls.time_reversed", "tls.unmatched",
    "tls.control.status", "tls.change_cipher_spec", "tls.alert_message",
    ("tls.alert_message." + ("level", "desc", "fatal", "close_notify")),
    ("tls.record." + ("content_type", "version", "length", "offset", "start_packet", "number", "wire_length", "split")),
    ("tls.handshake." + (
      "type", "length", "version", "cipher_count", "ciphersuite",
      "selected_version", "server_name_length", "alpn_count", "extension_count",
      "offered_tls13", "offered_tls12", "alpn_h2", "alpn_http11", "retry",
      "session_id_length", "start_packet", "records", "status", "extensions_server_name",
      "certificates_length", "certificate_count", "certificate_leaf_length",
      "certificate_start_packet", "certificate_records", "certificate_status"
    ))
] | sort)
