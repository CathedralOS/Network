# TShark columns in the same order as the service-statistics.mk recipe.
# Keep the epoch strings intact, including trailing fractional zeroes.
BEGIN { FS=OFS="\t" }
{
    transport=($5=="" ? "udp" : "tcp")
    source=($5=="" ? $8 : $5)
    destination=($5=="" ? $9 : $6)
    stream=($5=="" ? $10 : $7)
    port=(source==53 || source==18184 ? source : destination)
    if (port!=53 && port!=18184) exit 1
    if (!packets[port]) {
        first[port]=$1
        first_time[port]=$2
    }
    last[port]=$1
    last_time[port]=$2
    if (!seen[port,transport,stream]++) conversations[port]++
    packets[port]++
    if (destination==port) clients[port]++
    if (transport=="tcp") tcp[port]++
    original[port]+=$3
    captured[port]+=$4
}
END {
    for (port in packets)
        print port, conversations[port], packets[port], clients[port]+0, packets[port]-clients[port], tcp[port]+0, packets[port]-tcp[port], captured[port], original[port], first[port], last[port], first_time[port], last_time[port]
}
