length == 7 and all(.[:6][]; .kind=="dns_quic" and .dns.basis=="address")
and .[0].evidence=="disputed" and .[0].disputed_packet==8 and .[0].evidence_packets==[3,4,10,12]
and .[1].evidence=="complete" and .[1].disputed_packet==null and .[1].evidence_packets==[7,11]
and .[2].evidence=="missing" and .[2].evidence_packets==[17]
and all(.[3:5][]; .evidence=="disputed" and .disputed_packet==19)
and .[5].evidence=="missing" and .[5].evidence_packets==[21,22]
and .[0]."quic.initial_in"==3 and .[0]."quic.response_in"==4
and .[0].server_initial_in==12 and .[0]."quic.handshake_in"==12
and .[0].client_initials==2 and .[0].last_client_initial==10
and .[0].dns.status=="candidate" and .[0].dns.live[0].reply_packet==2
and .[0].dns.live[0].reply_to_initial_ticks=="1000" and .[0].dns.query_to_response_ticks=="3000"
and .[1]."quic.initial_in"==7 and .[1]."quic.handshake_in"==11
and .[1].dns.status=="ambiguous" and (.[1].dns.live | map(.query_packet))==[1,5]
and .[1].dns.query_to_response_ticks==null
and .[2].dns.status=="candidate" and .[2].dns.rejected[0].reason=="expired"
and .[2].dns.live[0].reply_packet==6 and .[2].status=="unanswered"
and .[3]."quic.initial_in"==18 and .[4]."quic.initial_in"==18
and .[3]."quic.initial_index"==1 and .[4]."quic.initial_index"==2
and .[3].status=="unanswered" and .[4].status=="unanswered"
and .[5].dns.status=="missing" and .[5]."quic.initial_in"==21
and .[5]."udp.stream"!=.[0]."udp.stream" and .[5]."flow.first"==20
and .[-1].kind=="dns_quic_summary" and .[-1].selected==6
and .[-1].conflicts==3 and .[-1].first_conflict==8
and .[-1].ambiguous==1 and .[-1].first_ambiguous==19
and .[-1].unmatched==2 and .[-1].first_unmatched==15
and .[-1].short_only_flows==1 and .[-1].first_short_only==23
and (tostring | test("fixture|other.test|reply_to_syn|scid|dcid|token";"i") | not)
