#!/usr/bin/env python3
"""Independent local TLS 1.3 + RFC 6455 WebSocket fixture peer using Python ssl + wsproto.

Listens on isolated loopback ports only:
  - port_p256 on 127.0.0.1 and ::1 (ECDSA P-256 2-cert chain)
  - port_p384 on 127.0.0.1 (ECDSA P-384 2-cert chain)
  - port_rsa  on 127.0.0.1 (RSA-2048 2-cert chain)
"""
import base64
import hashlib
import socket
import ssl
import struct
import sys
import threading
import time
from wsproto import ConnectionType, WSConnection
from wsproto.events import (
    AcceptConnection,
    BytesMessage,
    CloseConnection,
    Ping,
    Pong,
    Request,
    TextMessage,
)


def make_tls_context(cert_path: str, key_path: str) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.options &= ~ssl.OP_CIPHER_SERVER_PREFERENCE
    ctx.load_cert_chain(certfile=cert_path, keyfile=key_path)
    ctx.set_alpn_protocols(["http/1.1"])
    return ctx


def read_http_request(conn: ssl.SSLSocket) -> bytes:
    buf = b""
    while b"\r\n\r\n" not in buf and len(buf) < 8192:
        chunk = conn.recv(4096)
        if not chunk:
            break
        buf += chunk
    return buf


def parse_ws_key(raw: bytes) -> str:
    for line in raw.decode("latin1").split("\r\n"):
        if line.lower().startswith("sec-websocket-key:"):
            return line.split(":", 1)[1].strip()
    return ""


def make_accept(key: str) -> str:
    digest = hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")).digest()
    return base64.b64encode(digest).decode("ascii")


def raw_frame(opcode: int, payload: bytes, fin: bool = True, mask_key: bytes | None = None) -> bytes:
    b0 = (0x80 if fin else 0x00) | (opcode & 0x0F)
    mbit = 0x80 if mask_key is not None else 0x00
    n = len(payload)
    if n < 126:
        hdr = bytes([b0, mbit | n])
    elif n <= 65535:
        hdr = struct.pack("!BBH", b0, mbit | 126, n)
    else:
        hdr = struct.pack("!BBQ", b0, mbit | 127, n)
    if mask_key is not None:
        masked = bytes(b ^ mask_key[i & 3] for i, b in enumerate(payload))
        return hdr + mask_key + masked
    return hdr + payload


def handle_raw_special(conn: ssl.SSLSocket, raw: bytes, path: str) -> None:
    key = parse_ws_key(raw)
    accept = make_accept(key)
    if path == "/bad-accept":
        bad = ("A" if accept[0] != "A" else "B") + accept[1:]
        resp = (
            "HTTP/1.1 101 Switching Protocols\r\n"
            "Connection: Upgrade\r\n"
            "Upgrade: websocket\r\n"
            f"Sec-WebSocket-Accept: {bad}\r\n\r\n"
        ).encode("ascii")
        conn.sendall(resp)
        time.sleep(0.05)
        return
    if path == "/masked-server":
        resp = (
            "HTTP/1.1 101 Switching Protocols\r\n"
            "Connection: Upgrade\r\n"
            "Upgrade: websocket\r\n"
            f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
        ).encode("ascii")
        conn.sendall(resp + raw_frame(1, b"illegal-mask", fin=True, mask_key=b"\x11\x22\x33\x44"))
        time.sleep(0.05)
        return
    if path == "/oversize":
        resp = (
            "HTTP/1.1 101 Switching Protocols\r\n"
            "Connection: Upgrade\r\n"
            "Upgrade: websocket\r\n"
            f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
        ).encode("ascii")
        conn.sendall(resp + raw_frame(2, b"\x5a" * 17000, fin=True))
        time.sleep(0.05)
        return
    if path == "/frag":
        resp = (
            "HTTP/1.1 101 Switching Protocols\r\n"
            "Connection: Upgrade\r\n"
            "Upgrade: websocket\r\n"
            f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
        ).encode("ascii")
        conn.sendall(resp)
        # Wait for client "go" via wsproto-compatible simple read (or direct frame), then send:
        #   frag 1: TEXT, fin=False, b"h\xc3"
        #   intervening PING, fin=True, b"hb"
        #   wait for client masked PONG b"hb"
        #   frag 2: CONT, fin=False, b"\xa9l"
        #   frag 3: CONT, fin=True,  b"lo"
        ws = WSConnection(ConnectionType.SERVER)
        # Feed synthetic request into wsproto so we can parse subsequent client frames cleanly.
        ws.receive_data(raw)
        for _ in ws.events():
            pass
        _ = ws.send(AcceptConnection())
        got_go = False
        while not got_go:
            chunk = conn.recv(4096)
            if not chunk:
                return
            ws.receive_data(chunk)
            for ev in ws.events():
                if isinstance(ev, TextMessage) and ev.data == "go":
                    got_go = True
        conn.sendall(raw_frame(1, b"h\xc3", fin=False) + raw_frame(9, b"hb", fin=True))
        got_pong = False
        while not got_pong:
            chunk = conn.recv(4096)
            if not chunk:
                return
            ws.receive_data(chunk)
            for ev in ws.events():
                if isinstance(ev, Pong) and ev.payload == b"hb":
                    got_pong = True
        conn.sendall(raw_frame(0, b"\xa9l", fin=False) + raw_frame(0, b"lo", fin=True))
        # Finish close handshake cleanly.
        while True:
            chunk = conn.recv(4096)
            if not chunk:
                return
            ws.receive_data(chunk)
            for ev in ws.events():
                if isinstance(ev, CloseConnection):
                    conn.sendall(ws.send(ev.response()))
                    return


def handle_client(raw_sock: socket.socket, ctx: ssl.SSLContext, port: int, log_lock: threading.Lock, log_path: str) -> None:
    try:
        raw_sock.settimeout(5.0)
        with ctx.wrap_socket(raw_sock, server_side=True) as conn:
            first = read_http_request(conn)
            if not first:
                return
            req_line = first.split(b"\r\n", 1)[0].decode("latin1")
            parts = req_line.split(" ")
            path = parts[1] if len(parts) >= 2 else "/"
            with log_lock:
                with open(log_path, "a", encoding="utf-8") as f:
                    f.write(f"REQ {port} {path} cipher={conn.cipher()[0]}\n")
            if path in ("/bad-accept", "/masked-server", "/oversize", "/frag"):
                handle_raw_special(conn, first, path)
                return
            ws = WSConnection(ConnectionType.SERVER)
            ws.receive_data(first)
            subproto = None
            origin_ok = False
            for ev in ws.events():
                if isinstance(ev, Request):
                    for k, v in ev.extra_headers:
                        if k.lower() == b"origin" and v.decode("latin1") == f"https://chat.fixture.test:{port}":
                            origin_ok = True
                    if path == "/proto":
                        if "chat.v1" not in ev.subprotocols:
                            return
                        subproto = "chat.v1"
                    elif path == "/proto-mismatch":
                        subproto = "wrong.v9"
                    elif path == "/proto-unsolicited":
                        subproto = "sneak"
            if not origin_ok:
                with log_lock:
                    with open(log_path, "a", encoding="utf-8") as f:
                        f.write(f"NO_ORIGIN {port} {path}\n")
                return
            if path in ("/proto-mismatch", "/proto-unsolicited"):
                # wsproto refuses sending a subprotocol not offered by client, so craft raw 101.
                key = parse_ws_key(first)
                accept = make_accept(key)
                resp = (
                    "HTTP/1.1 101 Switching Protocols\r\n"
                    "Connection: Upgrade\r\n"
                    "Upgrade: websocket\r\n"
                    f"Sec-WebSocket-Accept: {accept}\r\n"
                    f"Sec-WebSocket-Protocol: {subproto}\r\n\r\n"
                ).encode("ascii")
                conn.sendall(resp)
                time.sleep(0.05)
                return
            conn.sendall(ws.send(AcceptConnection(subprotocol=subproto)))
            if path == "/hang":
                time.sleep(1.5)
                return
            if path == "/peer-close":
                conn.sendall(ws.send(TextMessage(data="bye")))
                conn.sendall(ws.send(CloseConnection(code=1001, reason="going-away")))
                try:
                    data = conn.recv(4096)
                    if data:
                        ws.receive_data(data)
                except OSError:
                    pass
                return
            text_buf = []
            bytes_buf = []
            while True:
                data = conn.recv(16384)
                if not data:
                    return
                ws.receive_data(data)
                for ev in ws.events():
                    if isinstance(ev, TextMessage):
                        text_buf.append(ev.data)
                        if ev.message_finished:
                            conn.sendall(ws.send(TextMessage(data="".join(text_buf))))
                            text_buf.clear()
                    elif isinstance(ev, BytesMessage):
                        bytes_buf.append(ev.data)
                        if ev.message_finished:
                            conn.sendall(ws.send(BytesMessage(data=b"".join(bytes_buf))))
                            bytes_buf.clear()
                    elif isinstance(ev, Ping):
                        conn.sendall(ws.send(ev.response()))
                    elif isinstance(ev, CloseConnection):
                        conn.sendall(ws.send(ev.response()))
                        return
    except (ssl.SSLError, OSError):
        pass
    finally:
        try:
            raw_sock.close()
        except OSError:
            pass


def serve(family: int, host: str, port: int, ctx: ssl.SSLContext, log_lock: threading.Lock, log_path: str) -> None:
    srv = socket.socket(family, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if family == socket.AF_INET6:
        srv.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    srv.bind((host, port))
    srv.listen(32)
    while True:
        try:
            client, _ = srv.accept()
        except OSError:
            break
        threading.Thread(
            target=handle_client,
            args=(client, ctx, port, log_lock, log_path),
            daemon=True,
        ).start()


def main() -> None:
    p256_port, p384_port, rsa_port, log_path = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3]), sys.argv[4]
    ctx_p256 = make_tls_context("p256.pem", "p256.key")
    ctx_p384 = make_tls_context("p384.pem", "p384.key")
    ctx_rsa = make_tls_context("rsa.pem", "rsa.key")
    log_lock = threading.Lock()
    listeners = [
        (socket.AF_INET, "127.0.0.1", p256_port, ctx_p256),
        (socket.AF_INET6, "::1", p256_port, ctx_p256),
        (socket.AF_INET, "127.0.0.1", p384_port, ctx_p384),
        (socket.AF_INET, "127.0.0.1", rsa_port, ctx_rsa),
    ]
    for fam, host, port, ctx in listeners:
        threading.Thread(target=serve, args=(fam, host, port, ctx, log_lock, log_path), daemon=True).start()
    print("READY", flush=True)
    while True:
        time.sleep(60)


if __name__ == "__main__":
    main()
