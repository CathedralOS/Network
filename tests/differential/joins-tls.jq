length == 12 and .[-1].selected == 11 and .[-1].tls_limited == 0
and .[0].tls.client_first == 6 and .[0].tls.server_first == 8
and .[0].tls.version == 771 and .[0].tls.sni == "agrees"
and .[0].tls.agreeing_replies == [2] and .[1].tls.sni == "different"
and .[2].status == "ambiguous" and .[2].tls.agreeing_replies == [20]
and .[3].tls.sni == "multiple" and .[3].tls.agreeing_replies == [31,33]
and .[4].status == "expired" and .[5].status == "missing"
and all(.[4,5]; .tls.sni == "no_candidate")
and .[6].tls.status == "partial" and .[7].tls.status == "gap"
and .[8].tls.status == "unanswered" and .[9].tls.status == "fatal_alert"
and .[9].tls.alert == 70 and .[10].tls.clock == "reversed"
and .[10].tls.response_ticks == null
and all(.[] | select(.stream != 0 and .stream != 9); .tls.query_to_response_ticks == null)
and (tostring | test("fixture|other.test"; "i") | not)
