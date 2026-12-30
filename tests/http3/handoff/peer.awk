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
/^http: stream .*\[:path:/ {
    if ($3 == "0x0" && $5 == "/index.html]" && sender == original && !requests) first++
    if ($3 == "0x4" && $5 == "/end]" && sender == replacement && answered && requests == 1) second++
    requests++
}
/Path validation against path .* succeeded/ {
    address = substr(replacement,8)
    if (address && index($0,"remote:" address "}")) validated++
}
END {
    if (bad || first != 1) exit 1
    if (scenario == "loss") exit (requests != 1 || replacement != "")
    if (!replacement || second != 1 || requests != 2) exit 1
    if (family == 4 && replacement !~ /^remote=\[127\.0\.0\.2\]:/) exit 1
    if (scenario == "ok" && !validated) exit 1
}
