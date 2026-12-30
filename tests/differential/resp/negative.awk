# One origin per scenario. Only the verified duplicate should lead
# to a command. A bad continuation must never resynchronize midstream.
function connection() {
    port=52000 + ++connections
    clock=100000*connections
    tcp(clock,0,2,100,0,"")
    tcp(clock+1000,1,18,200,101,"")
}
BEGIN {
    client="c0000201"
    server="c0000202"
    service=16379
    first="2a310d0a24340d0a50"
    last="494e470d0a"
    if (pressure) {
        connection()
        tcp(clock+2000,1,24,201,101,"24383338383630390d0a")
        exit
    }

    connection()
    tcp(clock+2000,0,24,101,201,first)
    tcp(clock+3000,0,24,101,201,first)
    tcp(clock+4000,0,24,110,201,last)
    connection()
    tcp(clock+2000,0,24,101,201,first)
    tcp(clock+3000,0,24,101,201,"00" substr(first,3))
    tcp(clock+4000,0,24,110,201,last)
    connection()
    tcp(clock+2000,0,24,101,201,first)
    tcp(clock+3000,0,24,111,201,last)
    connection()
    tcp(clock+2000,0,24,101,201,first)
    connection()
    tcp(clock+2000,0,24,101,201,"2a310d0a242d310d0a" first last)
    connection()
    tcp(clock+2000,1,24,201,101,"25310d0a")
    connection()
    tcp(clock+2000,0,24,101,201,first)
    tcp(clock+3000,1,20,201,110,"")
    tcp(clock+4000,0,24,110,201,last)
}
