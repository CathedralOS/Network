# Secure HTTP/2 WebSocket lab

Run at the Network root on Linux x86-64 with Omega, OpenSSL 3, Bash,
GNU Make, unshare, ip, strace, Node and the JavaScript package
`ws` available. The independent fixture used Node 24.22.3 and
`ws` 8.23.4. The client and its application are Omega.

```sh
npm install --ignore-scripts --no-audit --no-fund --prefix "$PWD/build/wspeer" ws@8.23.4
NODE_PATH="$PWD/build/wspeer/node_modules" make -f tests/wss2/Makefile check
```

The optional installation step requires package registry access.
If `ws` is already on Node's module path omit it. The lab requires
unprivileged user and network namespaces. It brings up only loopback in
a fresh namespace and never falls back to host networking. It creates
a disposable CA and server certificate, then removes keys and trust
material. Logs under `build/wss2/isolated.*` contain fixture events
and client socket operations.

In a container already isolated with `--network none`, run
`make -f tests/wss2/Makefile check browser ISOLATED=1`. This mode
refuses any interface list except the single loopback interface.
It keeps the same socket trace and close accounting. CI uses Node
24 with Debian 13's `node-ws` and strace as an unprivileged user.
The local isolated replay also passed with Node 24.22.3 and ws 8.18.1.

[Node and nghttp2](peer.cjs) validate the CONNECT fields, SNI, ALPN
and TLS 1.3. A `ws` receiver enforces client masking. The peer waits
for text and binary messages on streams 1 and 3 on **the same session**,
then splits a UTF-8 scalar around another stream's binary response,
a Close and a Ping. The [client](main.omg) checks exact payloads and
both Close handshakes under a 4 MiB stack. A second run uses one stream.

Four bad grants or routes must cause no contact. Other cases cover
HTTP refusal, RST_STREAM, cancellation, timeout, disabled extended
CONNECT, absent ALPN, a TLS 1.2-only server, wrong DNS identity and an
untrusted certificate chain. The recipe verifies all eleven client
connections to loopback and their matching socket closes.
