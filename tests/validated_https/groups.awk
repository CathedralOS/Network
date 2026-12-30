# Compare the nginx connection ID on H2 or the remote UDP port on H3.
# The syscall trace independently checks socket counts, release before
# each new lookup and no origin contact for fresh hits.
$2 == "app.signed.example.net" && ($3 == "/one" || $3 == "/two") {
    if ($6 != "[]" || $7 != "[]" || NF != 7) exit 1
    if ($4 == 200 && $5 == "[]") cold++
    else if ($4 == 304 && $5 == "[\"" substr($3, 2) "\"]") revalidated++
    else exit 1
    if ($3 == "/one") {
        if (first[$4]) exit 1
        first[$4] = $1
    } else if (!first[$4] || first[$4] != $1) exit 1
}
$2 == "short.signed.example.net" && $3 == "/one" {
    if ($4 != 200 || $5 != "[]" || $6 != "[]" || $7 != "[]") exit 1
    short_lived = $1
}
$2 == "short.signed.example.net" && $3 == "/late" && short_lived {
    if (short_lived != $1) exit 1
    expired++
}
END {
    if (cold != 2 || revalidated != 2 || expired != 1) exit 1
}
