length == 7
and map(.field) == ["dns.time","join.reply_to_syn","tcp.analysis.initial_rtt","join.ack_to_client","tls.time","join.query_to_response",null]
and map(.samples) == [4,4,11,9,7,2,null]
and map(.missing) == [7,7,0,2,4,9,null]
and all(.[:6][]; .kind == "latency_summary" and .excluded == 0 and .saturated == false and .unit == "seconds")
and .[4].p50.rank == 4 and .[4].p95.rank == 7
and (.[5].p99.high|tonumber) == 0.014 and .[5].p99.high_packet == 9
and .[-1].kind == "join_summary" and .[-1].selected == 11 and .[-1].tls_limited == 0
