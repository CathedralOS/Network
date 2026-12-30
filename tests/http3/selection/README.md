# Selecting a transport on first contact

Run the [selection client](main.omg) with quiche 0.30.2, the TCP browser
dependencies, nginx with HTTP/2 and Python with aioquic 1.2 in the
[isolated peer environment](../../../docs/verification.md).
Use an isolated network namespace with only loopback up.

```sh
make -f tests/http3/selection/Makefile
make -f tests/http3/selection/Makefile trace
```

The second invocation requires strace. A successful log must show each
Internet socket closing before the next contact, the authorized port
on every TCP connect, and the counts below **per address family**.
The independent [UDP peer](peer.py) and [TCP peer](peer.conf) also log
HTTP requests, including any cookie. Both return a Secure cookie. The
second navigation must remain anonymous.

| Case | UDP binds | TCP connects | Expected observation |
| --- | ---: | ---: | --- |
| invalid | 0 | 0 | First wait equals total budget |
| success | 2 | 0 | Two HTTP/3 pages delayed 550 ms each, beyond the 350 ms first wait |
| silent | 1 | 2 | One silent UDP endpoint, then two HTTP/2 pages |
| http1 | 1 | 2 | Same sequence with HTTP/1.1 |
| redirect | 1 | 2 | HTTPS redirect returned to the caller, then explicit GET of its target |
| offsite | 1 | 1 | Cross-origin redirect closes the profile |
| noise | 1 | 0 | Even an unusable datagram prevents the switch |
| stall | 1 | 0 | Server receives one GET and never replies |
| untrusted | 1 | 0 | No GET on either transport |
| late | 1 | 1 | TCP transfer exhausts the total budget, no page published |

After successful paired loads a changed grant ID must fail locally. Every
case revokes the profile and attempts another visit. No new socket may
open. Inspect the latest private directory in `build/selection` for traces.
The peer supplies fixture responses only. Omega owns the decision checks.
