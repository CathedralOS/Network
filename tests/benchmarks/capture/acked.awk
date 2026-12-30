# Follow emits hexadecimal bytes for A and indented rows for B.
# The last 32 KiB starts with 41, including after a complete cycle.
BEGIN {
    zeros = "0"
    for (power = 0; power < 16; power++) zeros = zeros zeros
    marker = "41" substr(zeros, 3)
}
NR <= 6 || /^====/ { next }
/^\t/ {
    if ($0 != "\t42" || received != blocks) bad = 1
    replies++
    next
}
{
    received++
    if ($0 != (received == blocks ? marker : zeros)) bad = 1
}
END {
    print "TShark followed", received, "blocks and", replies, "reply rows"
    if (bad || received != blocks || replies != 1) exit 1
}
