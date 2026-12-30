# HTTP over loopback TCP

From the Network root on Linux x86-64 with the Omega compiler and library configured, run

```sh
timeout 120 omega build --build-dir build/http-loopback examples/http/build.omg </dev/null
timeout 10 build/http-loopback/http_loopback </dev/null
```

A successful native run exits zero and prints

```text
HTTP/1.1 loopback passed: POST /ping, 200 chunked pong
```

The executable runs both roles in one process using real TCP sockets. It binds 127.0.0.1 with port zero, connects to the resulting ephemeral address and includes that port in the HTTP Host field. It needs no DNS server or external network. All handles are explicitly closed.

- [main.omg](main.omg) opens the listener, completes a nonblocking connect, accepts a connection and checks close results. The connect wait is bounded to one second. An outstanding connection is cancelled on timeout.
- [transfer.omg](transfer.omg) runs nonblocking sends and reads. Each socket operation waits up to 100 ms for readiness. Sends use windows of at most eleven bytes and advance by the actual transferred count. Every read exposes at most seven new bytes, so both parsers encounter multiple incomplete prefixes. Each transfer allows at most 128 attempts. A short read is distinct from EOF. An exhausted budget, readiness timeout, unexpected EOF or excess data fails the exchange.
- [exchange.omg](exchange.omg) checks the parsed method, target and fixed-length request body before replying. The client verifies status 200 and both chunk payloads in the parsed response. The bounded 256-byte input buffer retains one HTTP message per direction.

This smoke test exercises the [HTTP framing library](../../protocols/http/README.md) with Omega's hosted TCP provider. Only the example has network authority. There is no persistent server, TLS or connection pool.
