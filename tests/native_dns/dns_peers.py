#!/usr/bin/env python3
"""Independent local DoT (TLS 1.3), DoH backend, and DoQ (RFC 9250 aioquic) peers
forwarding live DNS wire queries to local dnsmasq on 127.0.0.1:25353."""
import asyncio
import base64
import socket
import ssl
import struct
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
from urllib.parse import parse_qs, urlparse

from aioquic.asyncio import QuicConnectionProtocol, serve
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import StreamDataReceived
import aioquic.tls as aq_tls
from cryptography.hazmat.primitives.asymmetric import ec as crypto_ec

# Backport Debian aioquic 0.9.x SECP384R1 signature-algorithm mapping if absent.
_orig_sig_algs = aq_tls.Context._signature_algorithms_for_private_key
def _patched_sig_algs(self):
    algs = _orig_sig_algs(self)
    if (
        not algs
        and isinstance(self.certificate_private_key, crypto_ec.EllipticCurvePrivateKey)
        and isinstance(self.certificate_private_key.curve, crypto_ec.SECP384R1)
    ):
        return [aq_tls.SignatureAlgorithm.ECDSA_SECP384R1_SHA384]
    return algs
aq_tls.Context._signature_algorithms_for_private_key = _patched_sig_algs

DNSMASQ_ADDR = ("127.0.0.1", 25353)
LOG_FILE = None


def log(msg: str) -> None:
    if LOG_FILE is not None:
        LOG_FILE.write(msg + "\n")
        LOG_FILE.flush()


def query_dnsmasq(wire: bytes) -> bytes:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(2.0)
        s.sendto(wire, DNSMASQ_ADDR)
        reply, _ = s.recvfrom(4096)
        return reply


class DohBackendHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _send_reply(self, status: int, content_type: str, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        parsed = urlparse(self.path)
        n = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(n)
        if parsed.path == "/wrong-media":
            log("DOH POST /wrong-media")
            self._send_reply(200, "application/json", b'{"Status":0}')
            return
        if parsed.path == "/not-found":
            log("DOH POST /not-found")
            self._send_reply(404, "text/plain", b"not found")
            return
        if parsed.path != "/dns-query":
            self._send_reply(404, "text/plain", b"not found")
            return
        if self.headers.get("Content-Type", "").lower() != "application/dns-message":
            self._send_reply(415, "text/plain", b"bad media")
            return
        reply = query_dnsmasq(body)
        log(f"DOH POST /dns-query qlen={len(body)} rlen={len(reply)}")
        self._send_reply(200, "application/dns-message", reply)

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path != "/dns-query":
            self._send_reply(404, "text/plain", b"not found")
            return
        qs = parse_qs(parsed.query)
        vals = qs.get("dns")
        if not vals:
            self._send_reply(400, "text/plain", b"missing dns")
            return
        b64 = vals[0]
        pad = "=" * ((4 - len(b64) % 4) % 4)
        wire = base64.urlsafe_b64decode(b64 + pad)
        reply = query_dnsmasq(wire)
        log(f"DOH GET /dns-query qlen={len(wire)} rlen={len(reply)}")
        self._send_reply(200, "application/dns-message", reply)


async def handle_dot_client(label: str, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
    count = 0
    try:
        while True:
            try:
                hdr = await reader.readexactly(2)
            except asyncio.IncompleteReadError:
                break
            length = struct.unpack("!H", hdr)[0]
            if length < 12:
                break
            wire = await reader.readexactly(length)
            reply = query_dnsmasq(wire)
            writer.write(struct.pack("!H", len(reply)) + reply)
            await writer.drain()
            count += 1
            log(f"DOT {label} query={count} qlen={len(wire)} rlen={len(reply)}")
    except Exception:
        pass
    finally:
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass


def make_tls13_ctx(cert: str, key: str) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(certfile=cert, keyfile=key)
    return ctx


class DoqProtocol(QuicConnectionProtocol):
    def __init__(self, *args, label: str = "doq", corrupt_qid: bool = False, **kwargs):
        super().__init__(*args, **kwargs)
        self._label = label
        self._corrupt_qid = corrupt_qid
        self._bufs = {}

    def quic_event_received(self, event):
        if isinstance(event, StreamDataReceived):
            sid = event.stream_id
            data = self._bufs.get(sid, b"") + event.data
            self._bufs[sid] = data
            if event.end_stream:
                self._bufs.pop(sid, None)
                if len(data) < 14:
                    return
                decl = struct.unpack("!H", data[:2])[0]
                if decl + 2 != len(data):
                    return
                wire = data[2:]
                if wire[0] != 0 or wire[1] != 0:
                    log(f"DOQ {self._label} sid={sid} rejected_nonzero_qid")
                    return
                reply = bytearray(query_dnsmasq(wire))
                if self._corrupt_qid:
                    reply[0] = 0x12
                    reply[1] = 0x34
                else:
                    reply[0] = 0x00
                    reply[1] = 0x00
                framed = struct.pack("!H", len(reply)) + bytes(reply)
                self._quic.send_stream_data(sid, framed, end_stream=True)
                self.transmit()
                log(f"DOQ {self._label} sid={sid} qlen={len(wire)} rlen={len(reply)}")


async def main():
    global LOG_FILE
    LOG_FILE = open("peers.log", "w", encoding="utf-8")

    # 1. Start DoH HTTP backend for nginx proxy_pass
    httpd = ThreadingHTTPServer(("127.0.0.1", 28080), DohBackendHandler)
    t = Thread(target=httpd.serve_forever, daemon=True)
    t.start()

    # 2. Start OpenSSL 3 TLS 1.3 DoT servers (P-256 v4+v6, P-384 v4, RSA-2048 v4)
    s_dot_v4 = await asyncio.start_server(
        lambda r, w: handle_dot_client("p256-v4", r, w),
        "127.0.0.1", 28853, ssl=make_tls13_ctx("p256.pem", "p256.key")
    )
    s_dot_v6 = await asyncio.start_server(
        lambda r, w: handle_dot_client("p256-v6", r, w),
        "::1", 28853, ssl=make_tls13_ctx("p256.pem", "p256.key")
    )
    s_dot_p384 = await asyncio.start_server(
        lambda r, w: handle_dot_client("p384-v4", r, w),
        "127.0.0.1", 28854, ssl=make_tls13_ctx("p384.pem", "p384.key")
    )
    s_dot_rsa = await asyncio.start_server(
        lambda r, w: handle_dot_client("rsa-v4", r, w),
        "127.0.0.1", 28855, ssl=make_tls13_ctx("rsa.pem", "rsa.key")
    )

    # 3. Start aioquic RFC 9250 DoQ servers (P-256, P-384, corrupt-QID refusal)
    def make_doq_cfg(cert: str, key: str) -> QuicConfiguration:
        cfg = QuicConfiguration(is_client=False, alpn_protocols=["doq"])
        cfg.load_cert_chain(cert, key)
        return cfg

    await serve(
        "127.0.0.1", 28856,
        configuration=make_doq_cfg("p256.pem", "p256.key"),
        create_protocol=lambda *a, **kw: DoqProtocol(*a, label="p256", corrupt_qid=False, **kw),
    )
    await serve(
        "127.0.0.1", 28857,
        configuration=make_doq_cfg("p384.pem", "p384.key"),
        create_protocol=lambda *a, **kw: DoqProtocol(*a, label="p384", corrupt_qid=False, **kw),
    )
    await serve(
        "127.0.0.1", 28858,
        configuration=make_doq_cfg("p256.pem", "p256.key"),
        create_protocol=lambda *a, **kw: DoqProtocol(*a, label="badqid", corrupt_qid=True, **kw),
    )

    log("READY")
    await asyncio.Future()


if __name__ == "__main__":
    asyncio.run(main())
