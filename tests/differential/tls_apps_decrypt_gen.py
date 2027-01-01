#!/usr/bin/env python3
"""Generate independent local-loopback TLS 1.3 and live aioquic QUIC v1/H3
captures with real SSLKEYLOGFILE secrets for differential verification of
`inspect_decoded` across all decrypted application protocol views:
  - DoT (RFC 7858 DNS over TLS)
  - MQTT-TLS (MQTT 3.1.1 and MQTT 5.0 over TLS 1.3)
  - WSS (RFC 6455 WebSocket over TLS 1.3)
  - gRPC / Protobuf over TLS 1.3 HTTP/2 (ALPN h2)
  - DoH (RFC 8484 DNS over HTTPS) over TLS 1.3 HTTP/1.1 & HTTP/2 (POST + GET)
  - DoQ (RFC 9250 DNS over QUIC) via live aioquic QUIC v1 (ALPN doq)
  - DoH over HTTP/3 via live aioquic QUIC v1/H3 (ALPN h3, POST + GET)
  - Adversarial tampered ciphertext & corrupt application framing fixtures
"""

import asyncio
import base64
import hashlib
import os
import socket
import ssl
import struct
import subprocess
import sys
import threading

from aioquic.asyncio import QuicConnectionProtocol, connect, serve
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import ProtocolNegotiated, StreamDataReceived

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import quic_decrypt_gen as qg
import tls_decrypt_gen as tg


def encode_dns_name(name: str) -> bytes:
    out = bytearray()
    for label in name.strip(".").split("."):
        raw = label.encode("ascii")
        out.append(len(raw))
        out.extend(raw)
    out.append(0)
    return bytes(out)


def build_dns_query(qid: int, qname: str, qtype: int = 1) -> bytes:
    hdr = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    return hdr + encode_dns_name(qname) + struct.pack("!HH", qtype, 1)


def build_dns_response(qid: int, qname: str, qtype: int, rdata: bytes, ttl: int = 300) -> bytes:
    hdr = struct.pack("!HHHHHH", qid, 0x8180, 1, 1, 0, 0)
    q = encode_dns_name(qname) + struct.pack("!HH", qtype, 1)
    ans = b"\xc0\x0c" + struct.pack("!HHIH", qtype, 1, ttl, len(rdata)) + rdata
    return hdr + q + ans


def h2_frame(ftype: int, flags: int, stream_id: int, payload: bytes) -> bytes:
    length = len(payload)
    return bytes([(length >> 16) & 0xFF, (length >> 8) & 0xFF, length & 0xFF, ftype, flags]) + struct.pack("!I", stream_id & 0x7FFFFFFF) + payload


def hpack_lit(name: bytes, val: bytes) -> bytes:
    assert len(name) < 128 and len(val) < 128
    return b"\x00" + bytes([len(name)]) + name + bytes([len(val)]) + val


def pb_varint(v: int) -> bytes:
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def pb_bytes(field_no: int, data: bytes) -> bytes:
    return pb_varint((field_no << 3) | 2) + pb_varint(len(data)) + data


def pb_uint(field_no: int, value: int) -> bytes:
    return pb_varint((field_no << 3) | 0) + pb_varint(value)


def grpc_lpm(msg: bytes, compressed: int = 0) -> bytes:
    return struct.pack("!BI", compressed, len(msg)) + msg


def mqtt_varlen(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n % 128
        n //= 128
        if n > 0:
            b |= 0x80
        out.append(b)
        if n == 0:
            break
    return bytes(out)


def mqtt_str(s: str) -> bytes:
    raw = s.encode("utf-8")
    return struct.pack("!H", len(raw)) + raw


def mqtt_pkt(ptype_flags: int, body: bytes) -> bytes:
    return bytes([ptype_flags]) + mqtt_varlen(len(body)) + body


def ws_frame(opcode: int, payload: bytes, mask_key: bytes | None = None, fin: bool = True) -> bytes:
    b0 = (0x80 if fin else 0x00) | (opcode & 0x0F)
    n = len(payload)
    mask_bit = 0x80 if mask_key is not None else 0x00
    if n < 126:
        hdr = bytes([b0, mask_bit | n])
    elif n < 65536:
        hdr = struct.pack("!BBH", b0, mask_bit | 126, n)
    else:
        hdr = struct.pack("!BBQ", b0, mask_bit | 127, n)
    if mask_key is not None:
        masked = bytes(payload[i] ^ mask_key[i % 4] for i in range(n))
        return hdr + mask_key + masked
    return hdr + payload


def generate_cert(cert_path: str, key_path: str) -> None:
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            key_path,
            "-out",
            cert_path,
            "-days",
            "1",
            "-subj",
            "/CN=localhost",
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def record_tls13_exchange(
    cert_path: str,
    key_path: str,
    pcap_path: str,
    keylog_path: str,
    wire_port: int,
    alpn: list[str] | None,
    client_chunks: list[bytes],
    server_handler,
) -> bytes:
    """Run a live loopback TLS 1.3 server+client through an in-process TCP tap,
    writing an Ethernet/IPv4/TCP PCAP (using wire_port as destination port so
    TShark heuristic/port dissection works identically) and real SSLKEYLOGFILE."""
    srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    srv_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    srv_ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    srv_ctx.load_cert_chain(cert_path, key_path)
    if alpn:
        srv_ctx.set_alpn_protocols(alpn)

    cli_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    cli_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    cli_ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    cli_ctx.check_hostname = False
    cli_ctx.verify_mode = ssl.CERT_NONE
    cli_ctx.keylog_filename = keylog_path
    if alpn:
        cli_ctx.set_alpn_protocols(alpn)

    backend = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    backend.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    backend.bind(("127.0.0.1", 0))
    backend.listen(4)
    backend_port = backend.getsockname()[1]

    proxy = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    proxy.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    proxy.bind(("127.0.0.1", 0))
    proxy.listen(4)
    proxy_port = proxy.getsockname()[1]

    frames: list[bytes] = []
    client_ip = "127.0.0.1"
    server_ip = "127.0.0.1"
    c_port = 51000 + (wire_port % 1000)
    s_port = wire_port
    c_seq = 10000
    s_seq = 20000
    frames.append(tg.make_tcp_frame(client_ip, server_ip, c_port, s_port, c_seq, 0, 0x02))
    c_seq += 1
    frames.append(tg.make_tcp_frame(server_ip, client_ip, s_port, c_port, s_seq, c_seq, 0x12))
    s_seq += 1
    frames.append(tg.make_tcp_frame(client_ip, server_ip, c_port, s_port, c_seq, s_seq, 0x10))

    lock = threading.Lock()
    seq_state = [c_seq, s_seq]
    server_err: list[Exception] = []

    def emit_dir(from_client: bool, data: bytes) -> None:
        with lock:
            off = 0
            while off < len(data):
                chunk = data[off : off + 1400]
                if from_client:
                    frames.append(tg.make_tcp_frame(client_ip, server_ip, c_port, s_port, seq_state[0], seq_state[1], 0x18, chunk))
                    seq_state[0] += len(chunk)
                else:
                    frames.append(tg.make_tcp_frame(server_ip, client_ip, s_port, c_port, seq_state[1], seq_state[0], 0x18, chunk))
                    seq_state[1] += len(chunk)
                off += len(chunk)

    def run_proxy() -> None:
        c_sock, _ = proxy.accept()
        s_sock = socket.create_connection(("127.0.0.1", backend_port), timeout=5.0)
        done = threading.Event()

        def pump(src: socket.socket, dst: socket.socket, from_client: bool) -> None:
            try:
                while True:
                    buf = src.recv(4096)
                    if not buf:
                        break
                    emit_dir(from_client, buf)
                    dst.sendall(buf)
            except OSError:
                pass
            finally:
                try:
                    dst.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

        t1 = threading.Thread(target=pump, args=(c_sock, s_sock, True), daemon=True)
        t2 = threading.Thread(target=pump, args=(s_sock, c_sock, False), daemon=True)
        t1.start()
        t2.start()
        t1.join(timeout=5.0)
        t2.join(timeout=5.0)
        c_sock.close()
        s_sock.close()
        done.set()

    def run_server() -> None:
        try:
            raw_conn, _ = backend.accept()
            with srv_ctx.wrap_socket(raw_conn, server_side=True) as tls_conn:
                server_handler(tls_conn)
        except Exception as exc:
            server_err.append(exc)

    tp = threading.Thread(target=run_proxy, daemon=True)
    ts = threading.Thread(target=run_server, daemon=True)
    tp.start()
    ts.start()

    received = bytearray()
    with socket.create_connection(("127.0.0.1", proxy_port), timeout=5.0) as raw_cli:
        with cli_ctx.wrap_socket(raw_cli, server_hostname="localhost") as tls_cli:
            if callable(client_chunks):
                client_chunks(tls_cli)
            else:
                for chunk in client_chunks:
                    tls_cli.sendall(chunk)
            tls_cli.settimeout(2.0)
            try:
                while True:
                    part = tls_cli.recv(4096)
                    if not part:
                        break
                    received.extend(part)
            except (socket.timeout, ssl.SSLError, OSError):
                pass

    ts.join(timeout=5.0)
    tp.join(timeout=5.0)
    backend.close()
    proxy.close()
    if server_err:
        raise server_err[0]

    frames.append(tg.make_tcp_frame(client_ip, server_ip, c_port, s_port, seq_state[0], seq_state[1], 0x11))
    seq_state[0] += 1
    frames.append(tg.make_tcp_frame(server_ip, client_ip, s_port, c_port, seq_state[1], seq_state[0], 0x11))
    seq_state[1] += 1
    frames.append(tg.make_tcp_frame(client_ip, server_ip, c_port, s_port, seq_state[0], seq_state[1], 0x10))
    tg.write_pcap(pcap_path, frames)
    return bytes(received)


def tamper_tls_pcap(src_pcap: str, dst_pcap: str) -> None:
    """Flip 1 bit inside the first TLS Application Data (0x17) record payload."""
    data = bytearray(open(src_pcap, "rb").read())
    off = 24
    flipped = False
    while off + 16 <= len(data):
        incl_len = struct.unpack_from("<I", data, off + 8)[0]
        pkt_start = off + 16
        pkt_end = pkt_start + incl_len
        # Ethernet(14) + IPv4(20) + TCP(20) = 54
        if incl_len >= 54 + 22 and data[pkt_start + 54] == 0x17 and data[pkt_start + 55] == 0x03 and data[pkt_start + 56] == 0x03:
            data[pkt_start + 54 + 10] ^= 0x01
            # Recompute TCP checksum
            ip_off = pkt_start + 14
            tcp_off = ip_off + 20
            tcp_bytes = bytearray(data[tcp_off:pkt_end])
            tcp_bytes[16] = 0
            tcp_bytes[17] = 0
            pseudo = bytes(data[ip_off + 12 : ip_off + 20]) + struct.pack("!BBH", 0, 6, len(tcp_bytes))
            csum = tg.checksum16(pseudo + bytes(tcp_bytes))
            struct.pack_into("!H", data, tcp_off + 16, csum)
            flipped = True
            break
        off = pkt_end
    assert flipped, "did not find TLS Application Data record to tamper"
    with open(dst_pcap, "wb") as f:
        f.write(data)


def generate_tls_captures(out_dir: str, cert_path: str, key_path: str) -> None:
    # 1. DoT (RFC 7858 DNS over TLS, port 853)
    dot_q = build_dns_query(0x4142, "dot.cathedral.test", 1)
    dot_r = build_dns_response(0x4142, "dot.cathedral.test", 1, socket.inet_aton("93.184.216.34"))

    def dot_server(conn: ssl.SSLSocket) -> None:
        hdr = conn.recv(2)
        qlen = struct.unpack("!H", hdr)[0]
        _ = conn.recv(qlen)
        conn.sendall(struct.pack("!H", len(dot_r)) + dot_r)

    record_tls13_exchange(
        cert_path,
        key_path,
        os.path.join(out_dir, "dot.pcap"),
        os.path.join(out_dir, "dot.keys"),
        853,
        None,
        [struct.pack("!H", len(dot_q)) + dot_q],
        dot_server,
    )

    # 2. MQTT 3.1.1 over TLS 1.3 (port 8883)
    m3_conn = mqtt_pkt(0x10, mqtt_str("MQTT") + b"\x04\x02" + struct.pack("!H", 60) + mqtt_str("omega-m3"))
    m3_connack = mqtt_pkt(0x20, b"\x00\x00")
    m3_pub = mqtt_pkt(0x32, mqtt_str("sensors/temp") + struct.pack("!H", 7) + b"22.5C")
    m3_puback = mqtt_pkt(0x40, struct.pack("!H", 7))
    m3_disc = mqtt_pkt(0xE0, b"")

    def mqtt3_server(conn: ssl.SSLSocket) -> None:
        _ = conn.recv(4096)
        conn.sendall(m3_connack)
        _ = conn.recv(4096)
        conn.sendall(m3_puback)
        _ = conn.recv(4096)

    record_tls13_exchange(
        cert_path,
        key_path,
        os.path.join(out_dir, "mqtt3_tls.pcap"),
        os.path.join(out_dir, "mqtt3_tls.keys"),
        8883,
        None,
        [m3_conn, m3_pub, m3_disc],
        mqtt3_server,
    )

    # 3. MQTT 5.0 over TLS 1.3 (port 8883)
    m5_conn = mqtt_pkt(0x10, mqtt_str("MQTT") + b"\x05\x02" + struct.pack("!H", 60) + b"\x00" + mqtt_str("omega-m5"))
    m5_connack = mqtt_pkt(0x20, b"\x00\x00\x00")
    m5_pub = mqtt_pkt(0x30, mqtt_str("telemetry/v5") + b"\x00" + b"ok-v5-tls")
    m5_disc = mqtt_pkt(0xE0, b"\x00\x00")

    def mqtt5_server(conn: ssl.SSLSocket) -> None:
        _ = conn.recv(4096)
        conn.sendall(m5_connack)
        _ = conn.recv(4096)

    record_tls13_exchange(
        cert_path,
        key_path,
        os.path.join(out_dir, "mqtt5_tls.pcap"),
        os.path.join(out_dir, "mqtt5_tls.keys"),
        8883,
        None,
        [m5_conn, m5_pub + m5_disc],
        mqtt5_server,
    )

    # 4. WSS (RFC 6455 WebSocket over TLS 1.3, port 443)
    ws_key = "dGhlIHNhbXBsZSBub25jZQ=="
    ws_accept = base64.b64encode(hashlib.sha1((ws_key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
    ws_req = (
        "GET /ws HTTP/1.1\r\n"
        "Host: localhost\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {ws_key}\r\n"
        "Sec-WebSocket-Version: 13\r\n\r\n"
    ).encode("ascii")
    ws_resp = (
        "HTTP/1.1 101 Switching Protocols\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Accept: {ws_accept}\r\n\r\n"
    ).encode("ascii")
    c_ws_text = ws_frame(1, b"hello-over-wss", mask_key=b"\x37\xfa\x21\x3d")
    s_ws_bin = ws_frame(2, b"\xde\xad\xbe\xef\x42", mask_key=None)
    c_ws_close = ws_frame(8, struct.pack("!H", 1000), mask_key=b"\x11\x22\x33\x44")
    s_ws_close = ws_frame(8, struct.pack("!H", 1000), mask_key=None)

    def wss_server(conn: ssl.SSLSocket) -> None:
        buf = conn.recv(4096)
        assert b"Upgrade: websocket" in buf
        conn.sendall(ws_resp)
        _ = conn.recv(4096)
        conn.sendall(s_ws_bin + s_ws_close)

    def wss_client(conn: ssl.SSLSocket) -> None:
        conn.sendall(ws_req)
        resp_hdr = conn.recv(4096)
        assert b"101 Switching Protocols" in resp_hdr
        conn.sendall(c_ws_text + c_ws_close)

    record_tls13_exchange(
        cert_path,
        key_path,
        os.path.join(out_dir, "wss.pcap"),
        os.path.join(out_dir, "wss.keys"),
        443,
        ["http/1.1"],
        wss_client,
        wss_server,
    )

    # 5. gRPC / Protobuf over TLS 1.3 HTTP/2 (ALPN h2, port 443)
    preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
    h2_settings = h2_frame(4, 0, 0, b"")
    h2_settings_ack = h2_frame(4, 1, 0, b"")
    grpc_req_hdrs = (
        hpack_lit(b":method", b"POST")
        + hpack_lit(b":scheme", b"https")
        + hpack_lit(b":path", b"/cathedral.echo.Echo/Ping")
        + hpack_lit(b":authority", b"localhost")
        + hpack_lit(b"content-type", b"application/grpc")
    )
    grpc_req_pb = pb_bytes(1, b"ping-tls") + pb_uint(2, 42)
    grpc_resp_hdrs = hpack_lit(b":status", b"200") + hpack_lit(b"content-type", b"application/grpc")
    grpc_resp_pb = pb_bytes(1, b"pong-tls") + pb_uint(2, 99)
    grpc_trailers = hpack_lit(b"grpc-status", b"0")

    def grpc_server(conn: ssl.SSLSocket) -> None:
        _ = conn.recv(4096)
        conn.sendall(
            h2_settings
            + h2_settings_ack
            + h2_frame(1, 0x04, 1, grpc_resp_hdrs)
            + h2_frame(0, 0x00, 1, grpc_lpm(grpc_resp_pb))
            + h2_frame(1, 0x05, 1, grpc_trailers)
        )

    grpc_pcap = os.path.join(out_dir, "grpc_tls.pcap")
    grpc_keys = os.path.join(out_dir, "grpc_tls.keys")
    record_tls13_exchange(
        cert_path,
        key_path,
        grpc_pcap,
        grpc_keys,
        443,
        ["h2"],
        [preface + h2_settings + h2_frame(1, 0x04, 1, grpc_req_hdrs) + h2_frame(0, 0x01, 1, grpc_lpm(grpc_req_pb))],
        grpc_server,
    )
    tamper_tls_pcap(grpc_pcap, os.path.join(out_dir, "tampered_grpc_tls.pcap"))

    # Corrupt gRPC length-prefix (declares 50 bytes, sends 3) -> exit 20
    def corrupt_grpc_server(conn: ssl.SSLSocket) -> None:
        _ = conn.recv(4096)
        conn.sendall(h2_settings + h2_settings_ack + h2_frame(1, 0x04, 1, grpc_resp_hdrs) + h2_frame(0, 0x01, 1, struct.pack("!BI", 0, 50) + b"abc"))

    record_tls13_exchange(
        cert_path,
        key_path,
        os.path.join(out_dir, "corrupt_grpc_tls.pcap"),
        os.path.join(out_dir, "corrupt_grpc_tls.keys"),
        443,
        ["h2"],
        [preface + h2_settings + h2_frame(1, 0x04, 1, grpc_req_hdrs) + h2_frame(0, 0x01, 1, grpc_lpm(grpc_req_pb))],
        corrupt_grpc_server,
    )

    # 6. DoH over TLS 1.3 HTTP/1.1 (POST + GET ?dns=<base64url>, port 443)
    doh1_q1 = build_dns_query(0x1111, "doh-post.cathedral.test", 1)
    doh1_r1 = build_dns_response(0x1111, "doh-post.cathedral.test", 1, socket.inet_aton("198.51.100.10"))
    doh1_q2 = build_dns_query(0x2222, "doh-get.cathedral.test", 28)
    doh1_r2 = build_dns_response(0x2222, "doh-get.cathedral.test", 28, socket.inet_pton(socket.AF_INET6, "2001:db8::1"))
    doh1_q2_b64 = base64.urlsafe_b64encode(doh1_q2).decode("ascii").rstrip("=")

    h1_req1 = (
        f"POST /dns-query HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/dns-message\r\nContent-Length: {len(doh1_q1)}\r\n\r\n"
    ).encode("ascii") + doh1_q1
    h1_req2 = (
        f"GET /dns-query?dns={doh1_q2_b64} HTTP/1.1\r\nHost: localhost\r\nAccept: application/dns-message\r\nConnection: close\r\n\r\n"
    ).encode("ascii")
    h1_resp1 = (
        f"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {len(doh1_r1)}\r\n\r\n"
    ).encode("ascii") + doh1_r1
    h1_resp2 = (
        f"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {len(doh1_r2)}\r\nConnection: close\r\n\r\n"
    ).encode("ascii") + doh1_r2

    def doh_h1_server(conn: ssl.SSLSocket) -> None:
        buf = bytearray()
        while len(buf) < len(h1_req1) + len(h1_req2):
            part = conn.recv(4096)
            if not part:
                break
            buf.extend(part)
        conn.sendall(h1_resp1 + h1_resp2)

    record_tls13_exchange(
        cert_path,
        key_path,
        os.path.join(out_dir, "doh_h1.pcap"),
        os.path.join(out_dir, "doh_h1.keys"),
        443,
        ["http/1.1"],
        [h1_req1 + h1_req2],
        doh_h1_server,
    )

    # Corrupt DoH body (4 bytes, not valid DNS) -> exit 20
    bad_h1_resp = b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: 4\r\nConnection: close\r\n\r\nBAD!"

    def bad_doh_server(conn: ssl.SSLSocket) -> None:
        _ = conn.recv(4096)
        conn.sendall(bad_h1_resp)

    record_tls13_exchange(
        cert_path,
        key_path,
        os.path.join(out_dir, "corrupt_doh_h1.pcap"),
        os.path.join(out_dir, "corrupt_doh_h1.keys"),
        443,
        ["http/1.1"],
        [h1_req1],
        bad_doh_server,
    )

    # 7. DoH over TLS 1.3 HTTP/2 (ALPN h2, POST on stream 1 + GET ?dns= on stream 3)
    doh2_q1 = build_dns_query(0x3333, "doh-h2.cathedral.test", 1)
    doh2_r1 = build_dns_response(0x3333, "doh-h2.cathedral.test", 1, socket.inet_aton("203.0.113.7"))
    doh2_q2 = build_dns_query(0x4444, "doh-h2-get.cathedral.test", 1)
    doh2_r2 = build_dns_response(0x4444, "doh-h2-get.cathedral.test", 1, socket.inet_aton("203.0.113.8"))
    doh2_q2_b64 = base64.urlsafe_b64encode(doh2_q2).decode("ascii").rstrip("=")

    h2_doh_req1 = (
        hpack_lit(b":method", b"POST")
        + hpack_lit(b":scheme", b"https")
        + hpack_lit(b":path", b"/dns-query")
        + hpack_lit(b":authority", b"localhost")
        + hpack_lit(b"content-type", b"application/dns-message")
    )
    h2_doh_req2 = (
        hpack_lit(b":method", b"GET")
        + hpack_lit(b":scheme", b"https")
        + hpack_lit(b":path", f"/dns-query?dns={doh2_q2_b64}".encode("ascii"))
        + hpack_lit(b":authority", b"localhost")
        + hpack_lit(b"accept", b"application/dns-message")
    )
    h2_doh_resp = hpack_lit(b":status", b"200") + hpack_lit(b"content-type", b"application/dns-message")

    def doh_h2_server(conn: ssl.SSLSocket) -> None:
        _ = conn.recv(4096)
        conn.sendall(
            h2_settings
            + h2_settings_ack
            + h2_frame(1, 0x04, 1, h2_doh_resp)
            + h2_frame(0, 0x01, 1, doh2_r1)
            + h2_frame(1, 0x04, 3, h2_doh_resp)
            + h2_frame(0, 0x01, 3, doh2_r2)
        )

    record_tls13_exchange(
        cert_path,
        key_path,
        os.path.join(out_dir, "doh_h2.pcap"),
        os.path.join(out_dir, "doh_h2.keys"),
        443,
        ["h2"],
        [
            preface
            + h2_settings
            + h2_frame(1, 0x04, 1, h2_doh_req1)
            + h2_frame(0, 0x01, 1, doh2_q1)
            + h2_frame(1, 0x05, 3, h2_doh_req2)
        ],
        doh_h2_server,
    )


class DoqServerProtocol(QuicConnectionProtocol):
    def __init__(self, *args, corrupt: bool = False, **kwargs):
        super().__init__(*args, **kwargs)
        self._bufs: dict[int, bytearray] = {}
        self._corrupt = corrupt

    def quic_event_received(self, event) -> None:
        if isinstance(event, StreamDataReceived):
            buf = self._bufs.setdefault(event.stream_id, bytearray())
            buf.extend(event.data)
            if event.end_stream:
                raw = bytes(buf)
                qlen = struct.unpack("!H", raw[:2])[0]
                q = raw[2 : 2 + qlen]
                qid = struct.unpack("!H", q[:2])[0]
                if event.stream_id == 0:
                    resp = build_dns_response(qid, "doq-a.cathedral.test", 1, socket.inet_aton("192.0.2.53"))
                else:
                    resp = build_dns_response(qid, "doq-aaaa.cathedral.test", 28, socket.inet_pton(socket.AF_INET6, "2001:db8::53"))
                if self._corrupt:
                    wire = struct.pack("!H", len(resp) + 99) + resp
                else:
                    wire = struct.pack("!H", len(resp)) + resp
                self._quic.send_stream_data(event.stream_id, wire, end_stream=True)
                self.transmit()


class DoqClientProtocol(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._waiters: dict[int, asyncio.Future] = {}
        self._bufs: dict[int, bytearray] = {}

    def quic_event_received(self, event) -> None:
        if isinstance(event, StreamDataReceived):
            buf = self._bufs.setdefault(event.stream_id, bytearray())
            buf.extend(event.data)
            if event.end_stream and event.stream_id in self._waiters:
                fut = self._waiters.pop(event.stream_id)
                if not fut.done():
                    fut.set_result(bytes(buf))

    async def query(self, dns_msg: bytes) -> bytes:
        sid = self._quic.get_next_available_stream_id()
        fut = asyncio.get_running_loop().create_future()
        self._waiters[sid] = fut
        self._quic.send_stream_data(sid, struct.pack("!H", len(dns_msg)) + dns_msg, end_stream=True)
        self.transmit()
        return await asyncio.wait_for(fut, timeout=5.0)


class H3DohServerProtocol(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._h3: H3Connection | None = None
        self._reqs: dict[int, dict] = {}

    def quic_event_received(self, event) -> None:
        if isinstance(event, ProtocolNegotiated):
            self._h3 = H3Connection(self._quic)
        if self._h3 is None:
            return
        for h3_ev in self._h3.handle_event(event):
            if isinstance(h3_ev, HeadersReceived):
                hdrs = dict(h3_ev.headers)
                info = self._reqs.setdefault(h3_ev.stream_id, {"path": hdrs.get(b":path", b""), "body": bytearray()})
                if h3_ev.stream_ended:
                    self._reply(h3_ev.stream_id, info)
            elif isinstance(h3_ev, DataReceived):
                info = self._reqs.setdefault(h3_ev.stream_id, {"path": b"", "body": bytearray()})
                info["body"].extend(h3_ev.data)
                if h3_ev.stream_ended:
                    self._reply(h3_ev.stream_id, info)

    def _reply(self, stream_id: int, info: dict) -> None:
        if info["body"]:
            resp = build_dns_response(0x5555, "doh-h3-post.cathedral.test", 1, socket.inet_aton("192.0.2.83"))
        else:
            resp = build_dns_response(0x6666, "doh-h3-get.cathedral.test", 1, socket.inet_aton("192.0.2.84"))
        assert self._h3 is not None
        self._h3.send_headers(
            stream_id,
            [
                (b":status", b"200"),
                (b"content-type", b"application/dns-message"),
                (b"content-length", str(len(resp)).encode("ascii")),
            ],
        )
        self._h3.send_data(stream_id, resp, end_stream=True)
        self.transmit()


class H3DohClientProtocol(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._h3: H3Connection | None = None
        self._waiters: dict[int, asyncio.Future] = {}
        self._bodies: dict[int, bytearray] = {}

    def quic_event_received(self, event) -> None:
        if isinstance(event, ProtocolNegotiated):
            self._h3 = H3Connection(self._quic)
        if self._h3 is None:
            return
        for h3_ev in self._h3.handle_event(event):
            if isinstance(h3_ev, DataReceived):
                self._bodies.setdefault(h3_ev.stream_id, bytearray()).extend(h3_ev.data)
                if h3_ev.stream_ended and h3_ev.stream_id in self._waiters:
                    fut = self._waiters.pop(h3_ev.stream_id)
                    if not fut.done():
                        fut.set_result(bytes(self._bodies[h3_ev.stream_id]))

    async def doh_post(self, dns_msg: bytes) -> bytes:
        assert self._h3 is not None
        sid = self._quic.get_next_available_stream_id()
        fut = asyncio.get_running_loop().create_future()
        self._waiters[sid] = fut
        self._h3.send_headers(
            sid,
            [
                (b":method", b"POST"),
                (b":scheme", b"https"),
                (b":authority", b"localhost"),
                (b":path", b"/dns-query"),
                (b"content-type", b"application/dns-message"),
                (b"content-length", str(len(dns_msg)).encode("ascii")),
            ],
        )
        self._h3.send_data(sid, dns_msg, end_stream=True)
        self.transmit()
        return await asyncio.wait_for(fut, timeout=5.0)

    async def doh_get(self, dns_msg: bytes) -> bytes:
        assert self._h3 is not None
        sid = self._quic.get_next_available_stream_id()
        fut = asyncio.get_running_loop().create_future()
        self._waiters[sid] = fut
        b64 = base64.urlsafe_b64encode(dns_msg).decode("ascii").rstrip("=")
        self._h3.send_headers(
            sid,
            [
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", b"localhost"),
                (b":path", f"/dns-query?dns={b64}".encode("ascii")),
                (b"accept", b"application/dns-message"),
            ],
            end_stream=True,
        )
        self.transmit()
        return await asyncio.wait_for(fut, timeout=5.0)


def free_udp_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class UdpTap:
    def __init__(self, backend_port: int, wire_port: int):
        self.backend_port = backend_port
        self.wire_port = wire_port
        self.frames: list[bytes] = []
        self.client_addr: tuple[str, int] | None = None
        self.front_tr = None
        self.back_tr = None

    async def start(self) -> int:
        loop = asyncio.get_running_loop()
        tap = self

        class Front(asyncio.DatagramProtocol):
            def connection_made(self, tr):
                tap.front_tr = tr

            def datagram_received(self, data, addr):
                tap.client_addr = addr
                tap.frames.append(qg.wrap_eth_ip_udp(b"\x7f\x00\x00\x01", b"\x7f\x00\x00\x01", addr[1], tap.wire_port, bytes(data)))
                if tap.back_tr is not None:
                    tap.back_tr.sendto(data, ("127.0.0.1", tap.backend_port))

        class Back(asyncio.DatagramProtocol):
            def connection_made(self, tr):
                tap.back_tr = tr

            def datagram_received(self, data, addr):
                if tap.client_addr is not None and tap.front_tr is not None:
                    tap.frames.append(qg.wrap_eth_ip_udp(b"\x7f\x00\x00\x01", b"\x7f\x00\x00\x01", tap.wire_port, tap.client_addr[1], bytes(data)))
                    tap.front_tr.sendto(data, tap.client_addr)

        tr_f, _ = await loop.create_datagram_endpoint(Front, local_addr=("127.0.0.1", 0))
        await loop.create_datagram_endpoint(Back, local_addr=("127.0.0.1", 0))
        return tr_f.get_extra_info("sockname")[1]

    def close(self) -> None:
        if self.front_tr:
            self.front_tr.close()
        if self.back_tr:
            self.back_tr.close()


async def generate_quic_captures(out_dir: str, cert_path: str, key_path: str) -> None:
    # 8. Live DoQ (RFC 9250, ALPN "doq", port 853) + corrupt DoQ
    for name, corrupt in [("doq_live", False), ("corrupt_doq_live", True)]:
        keylog_path = os.path.join(out_dir, f"{name}.keys")
        pcap_path = os.path.join(out_dir, f"{name}.pcap")
        srv_port = free_udp_port()
        srv_cfg = QuicConfiguration(alpn_protocols=["doq"], is_client=False)
        srv_cfg.load_cert_chain(cert_path, key_path)
        srv = await serve("127.0.0.1", srv_port, configuration=srv_cfg, create_protocol=lambda *a, **kw: DoqServerProtocol(*a, corrupt=corrupt, **kw))
        tap = UdpTap(srv_port, 853)
        tap_port = await tap.start()
        try:
            with open(keylog_path, "w", encoding="ascii") as kl:
                cli_cfg = QuicConfiguration(alpn_protocols=["doq"], is_client=True, verify_mode=ssl.CERT_NONE, secrets_log_file=kl)
                async with connect("127.0.0.1", tap_port, configuration=cli_cfg, create_protocol=DoqClientProtocol) as cli:
                    r0 = await cli.query(build_dns_query(0, "doq-a.cathedral.test", 1))
                    assert len(r0) > 12
                    if not corrupt:
                        r4 = await cli.query(build_dns_query(0, "doq-aaaa.cathedral.test", 28))
                        assert len(r4) > 12
                    cli.close()
                    await asyncio.sleep(0.08)
        finally:
            tap.close()
            srv.close()
        qg.write_pcap(pcap_path, tap.frames)

    # 9. Live HTTP/3 DoH (RFC 8484 over ALPN "h3", port 443)
    keylog_path = os.path.join(out_dir, "doh_h3_live.keys")
    pcap_path = os.path.join(out_dir, "doh_h3_live.pcap")
    srv_port = free_udp_port()
    srv_cfg = QuicConfiguration(alpn_protocols=H3_ALPN, is_client=False)
    srv_cfg.load_cert_chain(cert_path, key_path)
    srv = await serve("127.0.0.1", srv_port, configuration=srv_cfg, create_protocol=H3DohServerProtocol)
    tap = UdpTap(srv_port, 443)
    tap_port = await tap.start()
    try:
        with open(keylog_path, "w", encoding="ascii") as kl:
            cli_cfg = QuicConfiguration(alpn_protocols=H3_ALPN, is_client=True, verify_mode=ssl.CERT_NONE, secrets_log_file=kl)
            async with connect("127.0.0.1", tap_port, configuration=cli_cfg, create_protocol=H3DohClientProtocol) as cli:
                r_post = await cli.doh_post(build_dns_query(0x5555, "doh-h3-post.cathedral.test", 1))
                assert len(r_post) > 12
                r_get = await cli.doh_get(build_dns_query(0x6666, "doh-h3-get.cathedral.test", 1))
                assert len(r_get) > 12
                cli.close()
                await asyncio.sleep(0.08)
    finally:
        tap.close()
        srv.close()
    qg.write_pcap(pcap_path, tap.frames)


def main() -> None:
    out_dir = sys.argv[1]
    os.makedirs(out_dir, exist_ok=True)
    cert_path = os.path.join(out_dir, "cert.pem")
    key_path = os.path.join(out_dir, "key.pem")
    generate_cert(cert_path, key_path)
    generate_tls_captures(out_dir, cert_path, key_path)
    asyncio.run(generate_quic_captures(out_dir, cert_path, key_path))


if __name__ == "__main__":
    main()
