# Parse the independent ngtcp2 packet and header log. Restrict the
# second request to the source which completed the challenge exchange.
/^Received packet:/ {
    sender = $4
    if (!original) original = sender
    if (sender != original) {
        if (!replacement) replacement = sender
        if (replacement != sender) bad = 1
    }
}
/frm rx .*1RTT PATH_CHALLENGE/ && sender == replacement {
    probes[$NF] = 1
}
/frm tx .*1RTT PATH_RESPONSE/ && ($NF in probes) {
    answered = 1
}
/frm tx .*1RTT STREAM\(.* id=0x4 / {
    carrying = 1
    if (/fin=1/) finished = 1
}
/^Sent packet:/ {
    if (carrying && $4 == original && !answered) before++
    if (carrying && $4 == replacement && answered) after++
    if (finished && $4 == replacement) final++
    carrying = finished = 0
}
/^http: stream .*\[:path:/ {
    if ($3 == "0x0" && $5 == "/index.html]" && sender == original && !requests) first++
    if ($3 == "0x4" && $5 == "/end]" && sender == replacement && answered && requests == 1) second++
    if ($3 == "0x4" && sender == original && requests == 1) {
        if (scenario == "short" && $5 == "/end]") prefix++
        if ((scenario == "during" || scenario == "silent") && $5 == "/file]") prefix++
    }
    requests++
}
/Path validation against path .* succeeded/ {
    address = substr(replacement,8)
    if (address && index($0,"remote:" address "}")) validated++
}
END {
    if (bad || first != 1) exit 1
    if (scenario == "loss") exit (requests != 1 || replacement != "")
    if (scenario == "short" || scenario == "silent") exit (requests != 2 || prefix != 1 || replacement != "")
    if (scenario == "during") {
        if (family == 4 && replacement !~ /^remote=\[127\.0\.0\.2\]:/) exit 1
        exit (requests != 2 || prefix != 1 || !replacement || !answered || !validated || !before || !after || !final)
    }
    if (!replacement || second != 1 || requests != 2) exit 1
    if (family == 4 && replacement !~ /^remote=\[127\.0\.0\.2\]:/) exit 1
    if (scenario == "ok" && !validated) exit 1
}
