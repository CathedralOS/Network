#!/usr/bin/env python3
"""Independent local SOCKS5, HTTP CONNECT, HTTPS CONNECT (TLS 1.3), and HTTP/1.1 echo backend
peers for testing Network's 100% static pure-Omega `hosted/native_proxy` client."""
import base64
import select
import socket
import ssl
import struct
import sys
import threading

EXPECTED_BASIC = "Basic " + base64.b64encode(b"alice:s3cret").decode("ascii")


def relay(a: socket.socket, b: socket.socket) -> None:
    a.setblocking(False)
    b.setblocking(False)
    try:
        while True:
            r, _, _ = select.select([a, b], [], [], 10.0)
            if not r:
                break
            for s in r:
                dst = b if s is a else a
                try:
                    data = s.recv(16384)
                except ssl.SSLWantReadError:
                    continue
                except OSError:
                    return
                if not data:
                    return
                view = memoryview(data)
                while len(view) > 0:
                    try:
                        n = dst.send(view)
                        view = view[n:]
                    except (BlockingIOError, ssl.SSLWantWriteError):
                        select.select([], [dst], [], 5.0)
                    except OSError:
                        return
    finally:
        for s in (a, b):
            try:
                s.close()
            except OSError:
                pass


def recv_exact(s: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            raise EOFError("short read")
        buf.extend(chunk)
    return bytes(buf)


def handle_socks5(conn: socket.socket, require_auth: bool) -> None:
    try:
        conn.settimeout(8.0)
        hdr = recv_exact(conn, 2)
        if hdr[0] != 5:
            return
        methods = recv_exact(conn, hdr[1])
        if require_auth:
            if 2 not in methods:
                conn.sendall(b"\x05\xff")
                return
            conn.sendall(b"\x05\x02")
            ah = recv_exact(conn, 2)
            if ah[0] != 1:
                conn.sendall(b"\x01\x01")
                return
            user = recv_exact(conn, ah[1])
            plen = recv_exact(conn, 1)[0]
            pwd = recv_exact(conn, plen)
            if user != b"alice" or pwd != b"s3cret":
                conn.sendall(b"\x01\x01")
                return
            conn.sendall(b"\x01\x00")
        else:
            if 0 not in methods:
                conn.sendall(b"\x05\xff")
                return
            conn.sendall(b"\x05\x00")

        req = recv_exact(conn, 4)
        if req[0] != 5 or req[1] != 1:
            conn.sendall(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
            return
        atyp = req[3]
        if atyp == 1:
            host = socket.inet_ntop(socket.AF_INET, recv_exact(conn, 4))
            fam = socket.AF_INET
        elif atyp == 3:
            dlen = recv_exact(conn, 1)[0]
            dom = recv_exact(conn, dlen).decode("ascii")
            host = "127.0.0.1" if dom == "origin.proxy.test" else dom
            fam = socket.AF_INET
        elif atyp == 4:
            host = socket.inet_ntop(socket.AF_INET6, recv_exact(conn, 16))
            fam = socket.AF_INET6
        else:
            conn.sendall(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
            return
        port = struct.unpack("!H", recv_exact(conn, 2))[0]

        try:
            up = socket.socket(fam, socket.SOCK_STREAM)
            up.settimeout(5.0)
            up.connect((host, port))
        except OSError:
            conn.sendall(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
            return

        conn.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01" + struct.pack("!H", port))
        relay(conn, up)
    except Exception:
        try:
            conn.close()
        except OSError:
            pass


def handle_http_connect(conn: socket.socket, require_auth: bool) -> None:
    try:
        conn.settimeout(8.0)
        buf = bytearray()
        while b"\r\n\r\n" not in buf and len(buf) < 8192:
            chunk = conn.recv(4096)
            if not chunk:
                return
            buf.extend(chunk)
        head = buf.decode("latin1")
        lines = head.split("\r\n")
        parts = lines[0].split(" ")
        if len(parts) < 3 or parts[0] != "CONNECT":
            conn.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
            return
        target = parts[1]
        headers = {}
        for ln in lines[1:]:
            if ":" in ln:
                k, v = ln.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        if require_auth and headers.get("proxy-authorization") != EXPECTED_BASIC:
            conn.sendall(
                b"HTTP/1.1 407 Proxy Authentication Required\r\n"
                b"Proxy-Authenticate: Basic realm=\"proxy\"\r\n"
                b"Content-Length: 0\r\n\r\n"
            )
            return
        if not target.startswith("origin.proxy.test:"):
            conn.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
            return
        port = int(target.split(":")[1])
        try:
            up = socket.create_connection(("127.0.0.1", port), timeout=5.0)
        except OSError:
            conn.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
            return
        conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        relay(conn, up)
    except Exception:
        try:
            conn.close()
        except OSError:
            pass


def handle_backend(conn: socket.socket) -> None:
    try:
        conn.settimeout(8.0)
        buf = bytearray()
        while b"\r\n\r\n" not in buf and len(buf) < 16384:
            chunk = conn.recv(4096)
            if not chunk:
                return
            buf.extend(chunk)
        sep = buf.index(b"\r\n\r\n")
        head = buf[:sep].decode("latin1")
        body = bytearray(buf[sep + 4 :])
        lines = head.split("\r\n")
        method, path = lines[0].split(" ")[:2]
        cl = 0
        for ln in lines[1:]:
            if ln.lower().startswith("content-length:"):
                cl = int(ln.split(":", 1)[1].strip())
        while len(body) < cl:
            chunk = conn.recv(min(16384, cl - len(body)))
            if not chunk:
                break
            body.extend(chunk)
        if path == "/hello":
            resp_body = b"hello-via-proxy"
        elif path == "/echo":
            resp_body = bytes(body[:cl])
        else:
            resp_body = b"not-found"
        status = "200 OK" if path in ("/hello", "/echo") else "404 Not Found"
        resp = (
            f"HTTP/1.1 {status}\r\n"
            f"Content-Type: application/octet-stream\r\n"
            f"Content-Length: {len(resp_body)}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii") + resp_body
        conn.sendall(resp)
    finally:
        try:
            conn.close()
        except OSError:
            pass


def serve_loop(srv: socket.socket, handler, tls_ctx=None) -> None:
    while True:
        try:
            c, _ = srv.accept()
        except OSError:
            return
        if tls_ctx is not None:
            def run_tls(raw=c):
                try:
                    raw.settimeout(8.0)
                    sc = tls_ctx.wrap_socket(raw, server_side=True)
                    handler(sc)
                except Exception:
                    try:
                        raw.close()
                    except OSError:
                        pass
            threading.Thread(target=run_tls, daemon=True).start()
        else:
            threading.Thread(target=handler, args=(c,), daemon=True).start()


def make_listener(port: int) -> socket.socket:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))
    s.listen(32)
    return s


def main() -> int:
    proxy_cert, proxy_key = sys.argv[1], sys.argv[2]
    tls_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    tls_ctx.load_cert_chain(certfile=proxy_cert, keyfile=proxy_key)
    tls_ctx.set_alpn_protocols(["http/1.1"])

    specs = [
        (19444, handle_backend, None),
        (19501, lambda c: handle_socks5(c, False), None),
        (19502, lambda c: handle_socks5(c, True), None),
        (19503, lambda c: handle_http_connect(c, False), None),
        (19504, lambda c: handle_http_connect(c, True), None),
        (19505, lambda c: handle_http_connect(c, True), tls_ctx),
    ]
    threads = []
    for port, fn, ctx in specs:
        srv = make_listener(port)
        t = threading.Thread(target=serve_loop, args=(srv, fn, ctx), daemon=True)
        t.start()
        threads.append(t)
    print("PROXY_PEERS_READY", flush=True)
    for t in threads:
        t.join()
    return 0


if __name__ == "__main__":
    sys.exit(main())
