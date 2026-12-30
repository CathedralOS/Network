# Send a complete one-command exchange out of order. The last byte of
# the command arrives in packet 3 and the first byte arrives in packet 4.
BEGIN {
    client="c0000201"
    server="c0000202"
    port=52001
    service=16379
    first="2a310d0a24340d0a50"
    last="494e470d0a"
    pong="2b504f4e470d0a"
    if (mode=="partial") pong=pong "24320d0a31"
    if (mode=="invalid") pong=pong "3a2d0d0a"
    if (mode=="unsupported") pong=pong "25310d0a"
    if (mode=="limit") pong=pong "24383338383630390d0a"
    if (mode=="silent") pong=""
    tcp(1000,0,2,100,0,"")
    tcp(2000,1,18,200,101,"")
    tcp(3000,0,24,110,201,last)
    if (mode!="gap") tcp(4000,0,24,101,201,first)
    tcp(5000,0,24,110,201,(mode=="conflict" ? "00" substr(last,3) : last))
    tcp(6000,1,25,201,115,pong)
    tcp(7000,0,17,115,202+length(pong)/2,"")
}
