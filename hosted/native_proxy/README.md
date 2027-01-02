# Pure-Omega Static Proxy Client (SOCKS5, HTTP CONNECT & Nested TLS 1.3-in-TLS 1.3 HTTPS CONNECT)

[client.omg](client.omg) provides 100% pure-Omega static proxy tunneling with
**zero OpenSSL, zero `libsoup`, zero `libc`, zero `ForeignCodeExecution`, and
zero `FilesystemContentRead`**:

- **`socks5_https_request`**: RFC 1928/1929 SOCKS5 TCP `CONNECT` (`NO_AUTH` or
  `USERPASS`, `ATYP_IPV4` / `ATYP_DOMAIN` / `ATYP_IPV6`) over
  [clients/socks5](../../clients/socks5/) followed by pure-Omega TLS 1.3
  HTTPS/1.1 or HTTP/2 (`ALPN h2`) via [native HTTPS](../native_https/).
- **`http_connect_https_request`**: RFC 9110 §9.3.6 plaintext HTTP/1.1 `CONNECT`
  (anonymous or `Proxy-Authorization: Basic` via
  [clients/http/tunnel.omg](../../clients/http/tunnel.omg), refusing trailing
  bytes before `ClientHello` and surfacing exact `proxy_status` codes such as
  `407`/`403`) followed by pure-Omega TLS 1.3 HTTPS/1.1 or HTTP/2.
- **`https_connect_https_request`**: True **nested TLS 1.3-in-TLS 1.3** over a
  single TCP socket — authenticates the outer TLS 1.3 session to `proxy_host`
  using `proxy_policy`, tunnels `CONNECT`, and authenticates the inner TLS 1.3
  session to the origin using an independent `origin_policy` (`TrustAnchor`,
  SAN, UTC clock, AEAD suite, and ECDHE entropy) before running HTTP/1.1 or
  HTTP/2 (`ALPN h2`).

## Verification

Run `make -f tests/native_proxy/Makefile trace` to verify SOCKS5 (`NO_AUTH` +
`USERPASS`, IPv4/Domain/IPv6), plaintext HTTP `CONNECT`, encrypted TLS 1.3-in-TLS
1.3 HTTPS `CONNECT`, live `nginx` TLS 1.3 HTTP/1.1 & HTTP/2 origins (2-cert
ECDSA P-256 and P-384 chains), auth/TLS/grant/connect refusal paths, static ELF
linkage (`not a dynamic executable`), `ulimit -s 3072`, and 100% socket closure.
