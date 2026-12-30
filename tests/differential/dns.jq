# Both files are the two-packet replay exchange with microsecond clocks.
($reference[0] | map(._source.layers)) as $rows |
length == 2 and
.[0].outcome == "query" and .[1].outcome == "matched" and .[1].candidates == [1] and
all(.[];
    $rows[.packet - 1] as $f |
    .name == $f["dns.qry.name"][0] and
    .qtype == ($f["dns.qry.type"][0]|tonumber) and
    .request == (($f["dns.response_to"][0] // "0")|tonumber) and
    .resolution == 6 and
    (if .delta_ticks == null then $f["dns.time"] == null
     else (.delta_ticks|tonumber) == ($f["dns.time"][0]|tonumber * 1000000 | round) end))
