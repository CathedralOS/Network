# TShark prints lengths and channel codes in hexadecimal. Parse
# explicitly so the same comparison works in mawk and GNU awk.
BEGIN { FS=OFS="\t" }
function number(text,    total,position,digit) {
    if (text ~ /^[0-9]+$/) return text+0
    if (text !~ /^0[xX][0-9A-Fa-f]+$/) exit 1
    for (position=3;position<=length(text);position++) {
        digit=index("0123456789abcdef",tolower(substr(text,position,1)))-1
        total=total*16+digit
    }
    return total
}
function values(field,    result,count,position,items) {
    count=split(field,items,",")
    for (position=1;position<=count;position++) result=result (position>1?",":"") number(items[position])
    return result
}
{ print $1,$2,values($3),values($4),values($5) }
