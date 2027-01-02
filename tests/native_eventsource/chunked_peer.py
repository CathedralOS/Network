#!/usr/bin/env python3
"""Independent local TLS 1.3 HTTP/1.1 chunked SSE fixture peer on 127.0.0.1.

Tests mid-field chunked streaming, real-time early cancellation while the
peer remains open, and timeout handling.
"""
import socket
import ssl
import sys
import threading
import time


def send_chunk(conn: ssl.SSLSocket, data: bytes) -> None:
    conn.sendall(f"{len(data):x}\r\n".encode("ascii") + data + b"\r\n")


def handle(raw_sock: socket.socket, ctx: ssl.SSLContext, log_lock: threading.Lock, log_path: str) -> None:
    try:
        raw_sock.settimeout(5.0)
        with ctx.wrap_socket(raw_sock, server_side=True) as conn:
            buf = b""
            while b"\r\n\r\n" not in buf and len(buf) < 8192:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                buf += chunk
            first_line = buf.split(b"\r\n", 1)[0].decode("latin1")
            parts = first_line.split(" ")
            path = parts[1] if len(parts) >= 2 else "/"
            with log_lock:
                with open(log_path, "a", encoding="utf-8") as f:
                    f.write(f"CHUNKED {path}\n")
            hdr = (
                "HTTP/1.1 200 OK\r\n"
                "Content-Type: text/event-stream; charset=utf-8\r\n"
                "Transfer-Encoding: chunked\r\n"
                "Connection: close\r\n\r\n"
            ).encode("ascii")
            if path == "/chunked":
                conn.sendall(hdr)
                for piece in (b"id: c", b"1\r", b"\ndata: spl", b"it-1\n\n", b"data: split-2\n\n"):
                    send_chunk(conn, piece)
                    time.sleep(0.01)
                conn.sendall(b"0\r\n\r\n")
            elif path == "/cancel-live":
                conn.sendall(hdr)
                send_chunk(conn, b"id: stop1\ndata: stop-me\n\n")
                # Keep connection open so client MUST cancel immediately after event 1.
                time.sleep(3.0)
            elif path == "/hang":
                conn.sendall(hdr)
                time.sleep(2.0)
    except (ssl.SSLError, OSError):
        pass
    finally:
        try:
            raw_sock.close()
        except OSError:
            pass


def main() -> None:
    port, log_path = int(sys.argv[1]), sys.argv[2]
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.options &= ~ssl.OP_CIPHER_SERVER_PREFERENCE
    ctx.load_cert_chain(certfile="p256.pem", keyfile="p256.key")
    ctx.set_alpn_protocols(["http/1.1"])
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(16)
    log_lock = threading.Lock()
    print("READY", flush=True)
    while True:
        try:
            client, _ = srv.accept()
        except OSError:
            break
        threading.Thread(target=handle, args=(client, ctx, log_lock, log_path), daemon=True).start()


if __name__ == "__main__":
    main()
