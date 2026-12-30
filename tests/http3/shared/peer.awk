# Independent ngtcp2 receive log. One client endpoint, four Initial
# source IDs and four different requests on stream zero.
$1=="Received" && $2=="packet:" {
    if ($4 !~ /^remote=\[.*\]:[0-9]+$/) exit 1
    endpoints[$4]=1
}
$3=="pkt" && $4=="rx" && / type=Initial / {
    if ($7 !~ /^scid=0x0000000[1-4][0-9a-f]+$/ || length($7)!=39) exit 1
    clients[$7]=1
    prefixes[substr($7,8,8)]=1
    servers[$2]=1
}
/\[:path: / {
    if ($3!="0x0") exit 1
    requests[$5]++
    count++
}
END {
    if (length(endpoints)!=1 || length(clients)!=4 || length(prefixes)!=4 || length(servers)!=4) exit 1
    if (count!=4 || requests["/full]"]!=1 || requests["/end]"]!=1 || requests["/index.html]"]!=1 || requests["/missing]"]!=1) exit 1
    print "ngtcp2 saw four HTTP/3 connections on one client port"
}
