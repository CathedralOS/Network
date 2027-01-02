#!/usr/bin/env python3
"""Independent live client interop & adversarial refusal suite against pure-Omega hosted/native_server.

Exercises our 100% static zero-OpenSSL / zero-libc Omega TLS 1.3 server with:
  - curl --tlsv1.3 --http1.1 (GET, HEAD, POST echo, SSE, keep-alive reuse)
  - curl --tlsv1.3 --http2 (ALPN h2 GET, POST echo)
  - Independent TLS 1.3 + HTTP/2 gRPC frame verification (checking trailing `grpc-status: 0`!)
  - openssl s_client -tls1_3 (full certificate chain verification & TLSv1.3 protocol check)
  - Python wsproto + ssl (TLS 1.3 RFC 6455 101 upgrade, TEXT, BINARY, PING/PONG, CLOSE 1000)
  - Adversarial refusals:
      1) Unmasked client WebSocket frame -> server CLOSE 1002 (PROTOCOL_ERROR)
      2) HTTP/1.1 Request Smuggling (Content-Length + Transfer-Encoding) -> 400 Bad Request
      3) HTTP/2 invalid connection preface on ALPN h2 -> GOAWAY (PROTOCOL_ERROR)
"""

import socket
import ssl
import struct
import subprocess
import sys

from wsproto import WSConnection, ConnectionType
from wsproto.events import (
    AcceptConnection,
    BytesMessage,
    CloseConnection,
    Ping,
    Pong,
    Request,
    TextMessage,
)


def run_curl(args):
    cmd = ["curl", "-q", "--noproxy", "*", "-sS", "--max-time", "8"] + args
    res = subprocess.run(cmd, capture_output=True, check=False)
    if res.returncode != 0:
        raise AssertionError(f"curl failed ({res.returncode}): {cmd}\nstderr={res.stderr.decode('utf-8', 'replace')}")
    return res.stdout


def tls_connect(host, port, ca_pem, alpn_protocols, ipv6=False):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_verify_locations(cafile=ca_pem)
    ctx.check_hostname = True
    if alpn_protocols:
        ctx.set_alpn_protocols(alpn_protocols)
    fam = socket.AF_INET6 if ipv6 else socket.AF_INET
    addr = ("::1", port, 0, 0) if ipv6 else ("127.0.0.1", port)
    raw = socket.socket(fam, socket.SOCK_STREAM)
    raw.settimeout(8.0)
    raw.connect(addr)
    ssock = ctx.wrap_socket(raw, server_hostname=host)
    assert ssock.version() == "TLSv1.3", f"expected TLSv1.3, got {ssock.version()}"
    return ssock


def recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise AssertionError(f"unexpected EOF waiting for {n} bytes (got {len(buf)})")
        buf.extend(chunk)
    return bytes(buf)


def read_h2_frame(sock):
    hdr = recv_exact(sock, 9)
    length = (hdr[0] << 16) | (hdr[1] << 8) | hdr[2]
    ftype = hdr[3]
    flags = hdr[4]
    sid = struct.unpack("!I", hdr[5:9])[0] & 0x7FFFFFFF
    payload = recv_exact(sock, length) if length else b""
    return ftype, flags, sid, payload


def make_h2_frame(ftype, flags, sid, payload):
    n = len(payload)
    hdr = bytes([(n >> 16) & 0xFF, (n >> 8) & 0xFF, n & 0xFF, ftype, flags]) + struct.pack("!I", sid)
    return hdr + payload


def encode_hpack_lit(name: bytes, val: bytes) -> bytes:
    return b"\x00" + bytes([len(name)]) + name + bytes([len(val)]) + val


def check_grpc_over_h2(host, port, ca_pem, ipv6=False):
    with tls_connect(host, port, ca_pem, ["h2"], ipv6=ipv6) as ssock:
        assert ssock.selected_alpn_protocol() == "h2"
        preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
        client_settings = make_h2_frame(4, 0, 0, b"")
        # Stream 1: POST /grpc.Echo/Say application/grpc with 5B LPM + 4B protobuf payload
        hblock = (
            b"\x83\x87"  # :method POST, :scheme https
            + encode_hpack_lit(b":path", b"/grpc.Echo/Say")
            + encode_hpack_lit(b"content-type", b"application/grpc")
        )
        hdr_frame = make_h2_frame(1, 0x04, 1, hblock)  # END_HEADERS
        grpc_payload = b"\x00\x00\x00\x00\x04\x08\x96\x01\x2a"
        data_frame = make_h2_frame(0, 0x01, 1, grpc_payload)  # END_STREAM
        ssock.sendall(preface + client_settings + hdr_frame + data_frame)

        got_headers = False
        got_data = b""
        got_trailers = b""
        while True:
            ftype, flags, sid, payload = read_h2_frame(ssock)
            if ftype == 4:  # SETTINGS
                if not (flags & 1):
                    ssock.sendall(make_h2_frame(4, 1, 0, b""))
            elif ftype == 1 and sid == 1:  # HEADERS
                if not got_headers:
                    got_headers = True
                    assert b"200" in payload and b"application/grpc" in payload, f"bad resp headers: {payload!r}"
                else:
                    got_trailers = payload
                    assert flags & 1, "expected END_STREAM on gRPC trailers"
                    break
            elif ftype == 0 and sid == 1:  # DATA
                got_data += payload
        assert got_data == grpc_payload, f"gRPC payload mismatch: {got_data!r}"
        assert b"grpc-status" in got_trailers and b"\x010" in got_trailers, f"missing grpc-status: 0 trailer: {got_trailers!r}"
        # Send graceful GOAWAY
        ssock.sendall(make_h2_frame(7, 0, 0, struct.pack("!II", 0, 0)))


def check_websocket_wsproto(host, port, ca_pem, ipv6=False):
    with tls_connect(host, port, ca_pem, ["http/1.1"], ipv6=ipv6) as ssock:
        assert ssock.selected_alpn_protocol() == "http/1.1"
        ws = WSConnection(ConnectionType.CLIENT)
        ssock.sendall(ws.send(Request(host=host, target="/ws")))
        accepted = False
        while not accepted:
            ws.receive_data(ssock.recv(4096))
            for ev in ws.events():
                if isinstance(ev, AcceptConnection):
                    accepted = True
        assert accepted

        # TEXT echo
        ssock.sendall(ws.send(TextMessage(data="hello-wsproto")))
        got_text = None
        while got_text is None:
            ws.receive_data(ssock.recv(4096))
            for ev in ws.events():
                if isinstance(ev, TextMessage):
                    got_text = ev.data
        assert got_text == "ws-echo:hello-wsproto", f"unexpected WS text: {got_text!r}"

        # PING -> PONG
        ssock.sendall(ws.send(Ping(payload=b"ping42")))
        got_pong = None
        while got_pong is None:
            ws.receive_data(ssock.recv(4096))
            for ev in ws.events():
                if isinstance(ev, Pong):
                    got_pong = ev.payload
        assert got_pong == b"ping42", f"unexpected PONG: {got_pong!r}"

        # BINARY echo
        ssock.sendall(ws.send(BytesMessage(data=b"\x00\x01\xfe\xff")))
        got_bin = None
        while got_bin is None:
            ws.receive_data(ssock.recv(4096))
            for ev in ws.events():
                if isinstance(ev, BytesMessage):
                    got_bin = ev.data
        assert got_bin == b"\x00\x01\xfe\xff", f"unexpected BINARY: {got_bin!r}"

        # Clean CLOSE 1000
        ssock.sendall(ws.send(CloseConnection(code=1000, reason="done")))
        got_close = None
        while got_close is None:
            chunk = ssock.recv(4096)
            if not chunk:
                break
            ws.receive_data(chunk)
            for ev in ws.events():
                if isinstance(ev, CloseConnection):
                    got_close = ev.code
        assert got_close == 1000, f"expected CLOSE 1000, got {got_close!r}"


def check_refusals(host, port, ca_pem, ipv6=False):
    # 1. Unmasked client WebSocket frame MUST be refused with CLOSE 1002 (RFC 6455 §5.1)!
    with tls_connect(host, port, ca_pem, ["http/1.1"], ipv6=ipv6) as ssock:
        ws = WSConnection(ConnectionType.CLIENT)
        ssock.sendall(ws.send(Request(host=host, target="/ws")))
        accepted = False
        while not accepted:
            ws.receive_data(ssock.recv(4096))
            for ev in ws.events():
                if isinstance(ev, AcceptConnection):
                    accepted = True
        # Send illegal UNMASKED client TEXT frame (FIN=1, op=1, MASK=0, len=3, "bad")
        ssock.sendall(b"\x81\x03bad")
        resp = ssock.recv(64)
        assert len(resp) >= 4 and resp[0] == 0x88 and resp[1] == 0x02, f"expected WS CLOSE frame, got {resp!r}"
        code = struct.unpack("!H", resp[2:4])[0]
        assert code == 1002, f"expected CLOSE 1002 (PROTOCOL_ERROR), got {code}"

    # 2. HTTP/1.1 Request Smuggling (simultaneous Content-Length + Transfer-Encoding) -> 400 Bad Request!
    with tls_connect(host, port, ca_pem, ["http/1.1"], ipv6=ipv6) as ssock:
        smuggle = (
            f"POST /echo HTTP/1.1\r\nHost: {host}\r\n"
            "Content-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
        ).encode()
        ssock.sendall(smuggle)
        resp = ssock.recv(4096)
        assert resp.startswith(b"HTTP/1.1 400 Bad Request\r\n"), f"expected 400 smuggling refusal, got {resp!r}"

    # 3. HTTP/2 Bad Preface on ALPN h2 -> GOAWAY (PROTOCOL_ERROR = 1)!
    with tls_connect(host, port, ca_pem, ["h2"], ipv6=ipv6) as ssock:
        assert ssock.selected_alpn_protocol() == "h2"
        ssock.sendall(b"GET / HTTP/1.1\r\nHost: bad\r\n\r\n")
        got_goaway = False
        for _ in range(4):
            ftype, _flags, _sid, payload = read_h2_frame(ssock)
            if ftype == 7:
                assert len(payload) == 8
                _lsid, err_code = struct.unpack("!II", payload)
                assert err_code == 1, f"expected GOAWAY PROTOCOL_ERROR(1), got {err_code}"
                got_goaway = True
                break
        assert got_goaway, "expected HTTP/2 GOAWAY on invalid preface"


def check_full_suite(host, port, ca_pem, ipv6=False):
    ip = "[::1]" if ipv6 else "127.0.0.1"
    resolve = f"{host}:{port}:{ip}"
    base = f"https://{host}:{port}"

    # 1. curl --tlsv1.3 --http1.1 GET /health + keep-alive reuse GET /health + POST /echo (1 TCP conn!)
    out_ka = run_curl([
        "--tlsv1.3", "--http1.1", "--cacert", ca_pem, "--resolve", resolve,
        "-w", "\n%{http_version}:%{num_connects}\n",
        f"{base}/health", f"{base}/health",
    ]).decode()
    assert out_ka.startswith("omega-native-tls13-okomega-native-tls13-ok") or "omega-native-tls13-ok" in out_ka
    assert ":1\n" in out_ka, f"expected 1 keep-alive TCP connection, got {out_ka!r}"

    # 2. curl --tlsv1.3 --http1.1 HEAD /health (headers only, 200)
    out_head = run_curl([
        "--tlsv1.3", "--http1.1", "-I", "--cacert", ca_pem, "--resolve", resolve,
        f"{base}/health",
    ]).decode()
    assert "HTTP/1.1 200 OK" in out_head and "Content-Length: 21" in out_head, f"bad HEAD: {out_head!r}"

    # 3. curl --tlsv1.3 --http1.1 POST /echo
    out_post = run_curl([
        "--tlsv1.3", "--http1.1", "--cacert", ca_pem, "--resolve", resolve,
        "-X", "POST", "--data-binary", "hello-h1-curl", f"{base}/echo",
    ]).decode()
    assert out_post == "echo:hello-h1-curl", f"bad H1 POST: {out_post!r}"

    # 4. curl --tlsv1.3 --http1.1 GET /sse
    out_sse = run_curl([
        "--tlsv1.3", "--http1.1", "--cacert", ca_pem, "--resolve", resolve,
        f"{base}/sse",
    ]).decode()
    assert out_sse == "event: tick\ndata: omega-sse-live\n\n", f"bad SSE: {out_sse!r}"

    # 5. curl --tlsv1.3 --http2 GET /health (ALPN h2 verified!)
    out_h2_get = run_curl([
        "--tlsv1.3", "--http2", "--cacert", ca_pem, "--resolve", resolve,
        "-w", "|v=%{http_version}",
        f"{base}/health",
    ]).decode()
    assert out_h2_get == "omega-native-tls13-ok|v=2", f"bad H2 GET: {out_h2_get!r}"

    # 6. curl --tlsv1.3 --http2 POST /echo
    out_h2_post = run_curl([
        "--tlsv1.3", "--http2", "--cacert", ca_pem, "--resolve", resolve,
        "-X", "POST", "--data-binary", "hello-h2-curl",
        "-w", "|v=%{http_version}",
        f"{base}/echo",
    ]).decode()
    assert out_h2_post == "echo:hello-h2-curl|v=2", f"bad H2 POST: {out_h2_post!r}"

    # 7. Independent gRPC over HTTP/2 with trailing `grpc-status: 0`
    check_grpc_over_h2(host, port, ca_pem, ipv6=ipv6)

    # 8. Independent openssl s_client -tls1_3 certificate verification + HTTP/1.1
    connect_arg = f"[::1]:{port}" if ipv6 else f"127.0.0.1:{port}"
    s_client = subprocess.run(
        [
            "openssl", "s_client", "-connect", connect_arg,
            "-servername", host, "-tls1_3", "-alpn", "http/1.1",
            "-CAfile", ca_pem, "-verify_return_error", "-verify_hostname", host,
            "-ign_eof",
        ],
        input=f"GET /health HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode(),
        capture_output=True,
        timeout=8,
        check=False,
    )
    sc_out = s_client.stdout.decode("utf-8", "replace")
    assert s_client.returncode == 0, f"openssl s_client failed: {s_client.stderr.decode('utf-8', 'replace')}"
    assert "Verification: OK" in sc_out and "TLSv1.3" in sc_out and "omega-native-tls13-ok" in sc_out, f"unexpected s_client output:\n{sc_out}"

    # 9. Independent Python wsproto + ssl RFC 6455 WebSocket over TLS 1.3
    check_websocket_wsproto(host, port, ca_pem, ipv6=ipv6)

    # 10-12. Adversarial refusals (unmasked WS -> 1002, H1 smuggling -> 400, H2 bad preface -> GOAWAY)
    check_refusals(host, port, ca_pem, ipv6=ipv6)


def check_quick_suite(host, port, ca_pem, ipv6=False):
    ip = "[::1]" if ipv6 else "127.0.0.1"
    resolve = f"{host}:{port}:{ip}"
    base = f"https://{host}:{port}"

    out_h1 = run_curl([
        "--tlsv1.3", "--http1.1", "--cacert", ca_pem, "--resolve", resolve,
        f"{base}/health",
    ]).decode()
    assert out_h1 == "omega-native-tls13-ok", f"bad quick H1: {out_h1!r}"

    out_h2 = run_curl([
        "--tlsv1.3", "--http2", "--cacert", ca_pem, "--resolve", resolve,
        "-w", "|v=%{http_version}",
        f"{base}/health",
    ]).decode()
    assert out_h2 == "omega-native-tls13-ok|v=2", f"bad quick H2: {out_h2!r}"

    check_websocket_wsproto(host, port, ca_pem, ipv6=ipv6)


def main():
    mode = sys.argv[1]
    host = sys.argv[2]
    port = int(sys.argv[3])
    ca_pem = sys.argv[4]
    if mode == "full_v4":
        check_full_suite(host, port, ca_pem, ipv6=False)
    elif mode == "quick_v4":
        check_quick_suite(host, port, ca_pem, ipv6=False)
    elif mode == "quick_v6":
        check_quick_suite(host, port, ca_pem, ipv6=True)
    else:
        raise SystemExit(f"unknown mode: {mode}")


if __name__ == "__main__":
    main()
