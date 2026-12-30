length == 8 and .[-1].tls_limited == 1
and .[0].tls.status == "server_hello" and .[0].tls.sni == "agrees"
and .[0].tls.payload_packets == [6,8,9,10,11,13,15]
and .[0].tls.duplicate_segments == 2 and .[0].tls.overlapping_prefixes == 1
and .[0].tls.client_packet == 10 and .[0].tls.server_packet == 15
and .[0].tls.failed_packet == null
and .[1].tls.status == "conflict" and .[1].tls.failed_packet == 24
and .[2].tls.status == "gap" and .[2].tls.failed_packet == 39
and .[3].tls.status == "unverified" and .[3].tls.failed_packet == 54
and .[4].tls.status == "limit" and (.[4].tls.payload_packets | length) == 128
and .[4].tls.failed_packet == 188
and .[5].tls.status == "server_hello" and .[5].tls.sni == "agrees"
and .[5].tls.duplicate_segments == 2 and .[5].tls.overlapping_prefixes == 0
and .[6].tls.status == "midstream" and .[6].tls.payload_packets == []
