# strace -f writes a thread ID before each call. Every Internet socket
# must close before changing transport or returning from the operation.
/bind\([0-9]+, .*AF_INET/ {
    if ($0 !~ / = 0$/ || count || tcp) exit 1
    split($2, fields, /[(),]/)
    live[fields[2]] = 1
    ++count
    ++udp
}
/connect\([0-9]+, .*AF_INET/ {
    if ($0 !~ /htons\(35462\)/ || count || !udp) exit 1
    split($2, fields, /[(),]/)
    live[fields[2]] = 1
    ++count
    ++tcp
}
/close\([0-9]+\)/ {
    split($2, fields, /[()]/)
    if (fields[2] in live) {
        if ($0 !~ / = 0$/) exit 1
        delete live[fields[2]]
        --count
    }
}
END {
    expected_udp = mode == "invalid" ? 0 : (mode == "success" ? 2 : 1)
    expected_tcp = (mode == "late" || mode == "offsite") ? 1 : (mode == "redirect" || mode == "http1" || mode == "silent" ? 2 : 0)
    if (count || tcp+0 != expected_tcp || udp+0 != expected_udp) exit 1
}
