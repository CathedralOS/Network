# These small TShark traces stay within a half-space of the first sequence.
# Record every position independently of the inspector's compact range union.
BEGIN { FS = OFS = "\t" }
{
    packet = $1
    sender = $2 ":" $3
    declared = $5 + 0
    captured = length($6) / 2
    syn = $7 == "True"
    fin = $8 == "True"
    reset = $9 == "True"
    if (reset || !(syn || fin || declared)) next
    if (captured > declared || captured != int(captured)) exit 1

    first = $4 + syn
    if (!(sender in origin)) origin[sender] = first
    if (first - origin[sender] >= 2147483648) first -= 4294967296
    if (origin[sender] - first >= 2147483648) first += 4294967296
    if (!(sender in left)) left[sender] = right[sender] = first
    fresh = repeated = filled = 0
    for (position = first; position < first + captured; position++) {
        key = sender ":" sprintf("%.0f", position)
        if (key in observed) {
            repeated++
        } else {
            if (position >= left[sender] && position < right[sender]) filled++
            observed[key] = 1
            fresh++
        }
    }
    if (first < left[sender]) left[sender] = first
    if (first + declared > right[sender]) right[sender] = first + declared
    total[sender] += fresh
    print packet, fresh, repeated, filled, right[sender] - left[sender] - total[sender]
}
