select(.kind=="quic_attempt" or .kind=="dns_quic") |
[."quic.connection.number",."udp.stream",."quic.long.version",."quic.initial_in",.status,
 ."quic.response_in",."quic.time_ticks",."quic.handshake_in",."quic.handshake_time_ticks",
 .last,.last_index,.long_headers,.packets,.client_bytes,.server_bytes,.client_initials,
 .timed_gaps,.min_gap_ticks,.max_gap_ticks] | @tsv
