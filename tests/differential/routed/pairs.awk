# The fixture has a unique UDP tuple and payload in each direction.
# Derive packet numbers and timestamps independently from TShark.
BEGIN { OFS = "\t" }
{
    if (NF != 10 || ($2 != "" && $3 != 1)) exit 1
    key = $7 "/" $8 "/" $9
    family = ($2 != "" ? 4 : 6)
    bytes = (family == 4 ? $5 : $6 + 40)
    hops = (family == 4 ? $2 : $4)
}
NR == FNR {
    if (key in number) exit 1
    number[key] = $1
    before[key] = hops
    clock[key] = $10
    next
}
{
    if (!(key in number) || before[key] == hops) exit 1
    print number[key], $1, family, bytes, before[key], hops, clock[key], $10
    delete number[key]
}
