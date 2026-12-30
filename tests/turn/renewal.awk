# Independent TShark evidence. Distinguish a fresh transaction from
# retransmitting the rejected request or changing the selected peer.
function require(ok) { if (!ok) failed = 1 }
NR == 7 {
    require($2 == "0x0008" && $3 ~ /0x0008,0x8028$/ && $9 == 30637)
    first_id = $6
    old_nonce = $8
}
NR == 8 {
    require($2 == "0x0118" && $4 == 4 && $5 == 38 && $6 == first_id && $7 == 7)
    require($3 !~ /0x0008/ && $3 ~ /0x8028$/ && $8 != "" && $8 != old_nonce)
    new_nonce = $8
}
NR == 9 {
    require($2 == "0x0008" && $3 ~ /0x0008,0x8028$/ && $9 == 30637)
    require($6 != first_id && $8 == new_nonce)
    retry_id = $6
}
NR == 10 {
    require($2 == "0x0108" && $3 ~ /0x0008,0x8028$/ && $6 == retry_id && $7 == 9)
}
NR == 22 { require($2 == "0x0104" && $7 == 21) }
END { if (failed || NR != 22) exit 1 }
