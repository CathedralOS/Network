length == 11 and .[-1].http_limited == 1 and .[-1].selected == 10
and all(.[:5][]; .http.response_ticks == "3000" and .http.duplicate_segments == 1)
and .[0].http.payload_packets == [6,7,8,9,11]
and .[0].http.host == "agrees" and .[0].http.agreeing_replies == [2]
and .[0].http.query_to_response_ticks == "11000"
and .[1].http.interim == 2 and .[1].http.server_first == 21
and .[2].http.doh_headers == "both" and .[2].http.method == "POST"
and .[2].http.payload_packets == [30,31,32,34,36]
and .[3].http.status == "connect" and .[3].http.connect_port == 443
and .[3].http.host == "unsupported" and .[3].http.query_to_response_ticks == null
and .[4].http.status == "switch" and .[4].http.code == 101
and .[5].http.status == "partial" and .[6].http.status == "unanswered"
and .[7].http.status == "invalid" and .[7].http.failed_packet == 83
and .[8].http.status == "conflict" and .[8].http.failed_packet == 94
and .[9].http.status == "limit" and .[9].http.interim == 8
and (tostring | test("fixture|private|secret|token|confidential|hidden|cookie|authorization|dns-query"; "i") | not)
