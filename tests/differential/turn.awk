# Map each TShark attribute occurrence to its TURN role. Family, port
# and address lists have different multiplicities for mixed routes.
BEGIN { FS = OFS = "\t" }
function decimal(hex,   cursor, value, digit) {
    if (hex == "") return ""
    if (hex !~ /^0x[0-9a-f]+$/) exit 1
    for (cursor = 3; cursor <= length(hex); cursor++) {
        digit = index("0123456789abcdef", substr(hex, cursor, 1)) - 1
        value = value * 16 + digit
    }
    return value
}
{
    count = split($3, attribute, ",")
    if (NF != 12 || $1 != NR || split($4, size, ",") != count) exit 1
    split($5, port, ",")
    split($6, family, ",")
    split($7, ipv4, ",")
    split($8, ipv6, ",")
    address_count = family_count = v4_count = v6_count = 0
    mapped = peer = relay = requested = data_bytes = ""
    peer_v4 = peer_high = peer_low = relay_v4 = relay_high = relay_low = ""
    for (slot = 1; slot <= count; slot++) {
        code = decimal(attribute[slot])
        if (code == 19) data_bytes = size[slot]
        if (code == 23) requested = decimal(family[++family_count])
        if (code != 18 && code != 22 && code != 32) continue
        number = port[++address_count]
        version = decimal(family[++family_count])
        if (version == 1 && ipv4[++v4_count] != "127.0.0.1") exit 1
        if (version == 2 && ipv6[++v6_count] != "::1") exit 1
        if (version != 1 && version != 2) exit 1
        if (code == 32) mapped = number
        if (code == 18) {
            peer = number
            if (version == 1) peer_v4 = 2130706433
            else { peer_high = 0; peer_low = 1 }
        }
        if (code == 22) {
            relay = number
            if (version == 1) relay_v4 = 2130706433
            else { relay_high = 0; relay_low = 1 }
        }
    }
    print NR, decimal($2), mapped, relay, relay_v4, relay_high, relay_low, peer, peer_v4, peer_high, peer_low, $9, requested, decimal($10), data_bytes, $11, $12
}
END { if (NR != 48) exit 1 }
