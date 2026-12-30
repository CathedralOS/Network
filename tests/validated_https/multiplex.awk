# Each signed group has a fresh connection. Stream order is immaterial.
NF != 7 || $4 != 200 || $5 != "[]" || $6 != "[]" || $7 != "[]" { exit 1 }
$2 == "app.signed.example.net" {
    if ($3 == "/blue") blue[$1]++
    else if ($3 == "/green") green[$1]++
    else exit 1
    next
}
$2 == "short.signed.example.net" {
    if ($3 == "/green") first=$1
    else if ($3 == "/expiry" && $1 == first) partial++
    else exit 1
    next
}
{ exit 1 }
END {
    if (NR != 6 || partial != 1 || length(blue) != 2 || first in blue) exit 1
    for (connection in blue)
        if (blue[connection] != 1 || green[connection] != 1) exit 1
}
