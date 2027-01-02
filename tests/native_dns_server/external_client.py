#!/usr/bin/env python3
"""Independent external client verifier for pure-Omega `hosted/native_dns_server`
(UDP RFC 1035, TCP RFC 1035 §4.2.2, DoT RFC 7858 TLS 1.3 ALPN `dot`, and DoQ RFC 9250 via `aioquic`).
"""

import asyncio
import base64
import socket
import ssl
import struct
import sys


def encode_qname(name: str) -> bytes:
    out = bytearray()
    for lbl in name.strip(".").split("."):
        b = lbl.encode("ascii")
        out.append(len(b))
        out.extend(b)
    out.append(0)
    return bytes(out)


def build_query(qid: int, name: str, qtype: int, flags: int = 0x0100, qclass: int = 1) -> bytes:
    return struct.pack("!HHHHHH", qid, flags, 1, 0, 0, 0) + encode_qname(name) + struct.pack("!HH", qtype, qclass)


def parse_header(resp: bytes):
    assert len(resp) >= 12, f"short DNS reply: {len(resp)}"
    qid, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", resp[:12])
    qr = (flags >> 15) & 1
    aa = (flags >> 10) & 1
    rcode = flags & 0x0F
    return qid, qr, aa, rcode, qd, an


def extract_first_rdata(resp: bytes) -> bytes:
    # Skip 12B header + QNAME + QTYPE(2) + QCLASS(2)
    off = 12
    while off < len(resp) and resp[off] != 0:
        off += 1 + resp[off]
    off += 1 + 4
    # Expect compressed pointer 0xc00c + type(2) + class(2) + ttl(4) + rdlen(2)
    assert off + 12 <= len(resp), "truncated answer RR"
    assert resp[off] == 0xC0 and resp[off + 1] == 0x0C, "unexpected owner ptr"
    rdlen = struct.unpack("!H", resp[off + 10 : off + 12])[0]
    return resp[off + 12 : off + 12 + rdlen]


def test_udp(port: int, ipv6: bool):
    fam = socket.AF_INET6 if ipv6 else socket.AF_INET
    addr = ("::1", port) if ipv6 else ("127.0.0.1", port)
    s = socket.socket(fam, socket.SOCK_DGRAM)
    s.settimeout(3.0)
    try:
        # 1. Adversarial short packet (<12B) ignored silently
        s.sendto(b"\x00\x01short", addr)
        # 2. A query (case-insensitive QNAME!)
        s.sendto(build_query(0x1122, "API.OMEGA.TEST", 1), addr)
        resp, _ = s.recvfrom(4096)
        qid, qr, aa, rcode, qd, an = parse_header(resp)
        assert (qid, qr, aa, rcode, an) == (0x1122, 1, 1, 0, 1), f"bad A hdr: {(qid, qr, aa, rcode, an)}"
        assert extract_first_rdata(resp) == bytes([198, 51, 100, 42])
        print(f"PASS ext_udp{'6' if ipv6 else '4'}_a_ci")

        # 3. AAAA query
        s.sendto(build_query(0x2233, "api.omega.test", 28), addr)
        resp, _ = s.recvfrom(4096)
        qid, qr, aa, rcode, qd, an = parse_header(resp)
        assert (qid, qr, aa, rcode, an) == (0x2233, 1, 1, 0, 1)
        assert extract_first_rdata(resp) == socket.inet_pton(socket.AF_INET6, "2001:db8::42")
        print(f"PASS ext_udp{'6' if ipv6 else '4'}_aaaa")

        if not ipv6:
            # 4. TXT query
            s.sendto(build_query(0x3344, "api.omega.test", 16), addr)
            resp, _ = s.recvfrom(4096)
            qid, qr, aa, rcode, qd, an = parse_header(resp)
            assert (qid, qr, aa, rcode, an) == (0x3344, 1, 1, 0, 1)
            assert extract_first_rdata(resp) == b"\x0dv=omega-dns-1"
            print("PASS ext_udp4_txt")

            # 5. NODATA (onlyv4.omega.test AAAA -> NOERROR, ANCOUNT=0)
            s.sendto(build_query(0x4455, "onlyv4.omega.test", 28), addr)
            resp, _ = s.recvfrom(4096)
            qid, qr, aa, rcode, qd, an = parse_header(resp)
            assert (qid, qr, aa, rcode, an) == (0x4455, 1, 1, 0, 0)
            print("PASS ext_udp4_nodata")

            # 6. NXDOMAIN
            s.sendto(build_query(0x5566, "missing.omega.test", 1), addr)
            resp, _ = s.recvfrom(4096)
            qid, qr, aa, rcode, qd, an = parse_header(resp)
            assert (qid, qr, aa, rcode, an) == (0x5566, 1, 1, 3, 0)
            print("PASS ext_udp4_nxdomain")

            # 7. FORMERR (QR=1 sent as query)
            s.sendto(build_query(0x6677, "api.omega.test", 1, flags=0x8100), addr)
            resp, _ = s.recvfrom(4096)
            qid, qr, aa, rcode, qd, an = parse_header(resp)
            assert (qid, qr, rcode, an) == (0x6677, 1, 1, 0)
            print("PASS ext_udp4_formerr")

            # 8. NOTIMP (Opcode=2)
            s.sendto(build_query(0x7788, "api.omega.test", 1, flags=0x1000), addr)
            resp, _ = s.recvfrom(4096)
            qid, qr, aa, rcode, qd, an = parse_header(resp)
            assert (qid, qr, rcode, an) == (0x7788, 1, 4, 0)
            print("PASS ext_udp4_notimp")
    finally:
        s.close()


def recv_exact(sock, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("unexpected EOF")
        buf.extend(chunk)
    return bytes(buf)


def tcp_dns_exchange(sock, wire: bytes) -> bytes:
    sock.sendall(struct.pack("!H", len(wire)) + wire)
    rlen = struct.unpack("!H", recv_exact(sock, 2))[0]
    return recv_exact(sock, rlen)


def test_tcp(port: int):
    # Connection 1: 2 persistent pipelined queries on ONE TCP socket
    s = socket.create_connection(("127.0.0.1", port), timeout=3.0)
    try:
        q1 = build_query(0x1001, "api.omega.test", 1)
        q2 = build_query(0x1002, "api.omega.test", 16)
        s.sendall(struct.pack("!H", len(q1)) + q1 + struct.pack("!H", len(q2)) + q2)
        l1 = struct.unpack("!H", recv_exact(s, 2))[0]
        r1 = recv_exact(s, l1)
        l2 = struct.unpack("!H", recv_exact(s, 2))[0]
        r2 = recv_exact(s, l2)
        assert parse_header(r1)[0] == 0x1001 and extract_first_rdata(r1) == bytes([198, 51, 100, 42])
        assert parse_header(r2)[0] == 0x1002 and extract_first_rdata(r2) == b"\x0dv=omega-dns-1"
        print("PASS ext_tcp4_pipelined_2q")
    finally:
        s.close()

    # Connection 2: invalid short length (<12B) refused cleanly
    s2 = socket.create_connection(("127.0.0.1", port), timeout=3.0)
    try:
        s2.sendall(struct.pack("!H", 4) + b"abcd")
        assert s2.recv(64) == b""
        print("PASS ext_tcp4_invalid_len_refused")
    finally:
        s2.close()


def test_dot(port: int, ipv6: bool, ca_pem: str, label: str):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_verify_locations(cafile=ca_pem)
    ctx.set_alpn_protocols(["dot"])
    host = "::1" if ipv6 else "127.0.0.1"
    raw = socket.create_connection((host, port), timeout=4.0)
    try:
        with ctx.wrap_socket(raw, server_hostname="dns.omega.test") as tls:
            assert tls.selected_alpn_protocol() == "dot", f"ALPN mismatch: {tls.selected_alpn_protocol()}"
            r1 = tcp_dns_exchange(tls, build_query(0x2001, "api.omega.test", 1))
            assert parse_header(r1)[0] == 0x2001 and extract_first_rdata(r1) == bytes([198, 51, 100, 42])
            r2 = tcp_dns_exchange(tls, build_query(0x2002, "api.omega.test", 28))
            assert parse_header(r2)[0] == 0x2002 and extract_first_rdata(r2) == socket.inet_pton(socket.AF_INET6, "2001:db8::42")
            print(f"PASS ext_dot_{label}_persistent_alpn_dot")
    finally:
        raw.close()


async def test_doq_async(port: int, ipv6: bool, ca_pem: str, label: str):
    import aioquic.tls as qtls
    from aioquic.asyncio.client import connect
    from aioquic.asyncio.protocol import QuicConnectionProtocol
    from aioquic.quic.configuration import QuicConfiguration
    from aioquic.quic.events import ConnectionTerminated, StreamDataReceived

    # Advertise ECDSA_SECP384R1_SHA384 alongside P-256 (aioquic 0.9.x supports verifying it)
    orig_init = qtls.Context.__init__

    def patched_init(self, *args, **kwargs):
        orig_init(self, *args, **kwargs)
        if qtls.SignatureAlgorithm.ECDSA_SECP384R1_SHA384 not in self._signature_algorithms:
            self._signature_algorithms = list(self._signature_algorithms) + [
                qtls.SignatureAlgorithm.ECDSA_SECP384R1_SHA384,
            ]

    qtls.Context.__init__ = patched_init

    host = "::1" if ipv6 else "127.0.0.1"
    fam = socket.AF_INET6 if ipv6 else socket.AF_INET

    # 1. Adversarial short Initial (<1200B) refused without crashing server
    adv = socket.socket(fam, socket.SOCK_DGRAM)
    adv.sendto(b"\xc0\x00\x00\x00\x01" + b"\x00" * 100, (host, port))
    adv.close()

    class DoqProto(QuicConnectionProtocol):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self._bufs = {}
            self._waiters = {}
            self.closed_error = None
            self.closed_ev = asyncio.Event()

        def quic_event_received(self, event):
            if isinstance(event, StreamDataReceived):
                self._bufs.setdefault(event.stream_id, bytearray()).extend(event.data)
                if event.end_stream and event.stream_id in self._waiters:
                    fut = self._waiters.pop(event.stream_id)
                    if not fut.done():
                        fut.set_result(bytes(self._bufs.pop(event.stream_id)))
            elif isinstance(event, ConnectionTerminated):
                self.closed_error = event.error_code
                self.closed_ev.set()
                for fut in self._waiters.values():
                    if not fut.done():
                        fut.set_exception(RuntimeError(f"closed:{event.error_code}"))
                self._waiters.clear()

        async def query(self, wire: bytes) -> bytes:
            sid = self._quic.get_next_available_stream_id(is_unidirectional=False)
            fut = asyncio.get_running_loop().create_future()
            self._waiters[sid] = fut
            self._quic.send_stream_data(sid, struct.pack("!H", len(wire)) + wire, end_stream=True)
            self.transmit()
            raw = await asyncio.wait_for(fut, timeout=4.0)
            rlen = struct.unpack("!H", raw[:2])[0]
            assert len(raw) == rlen + 2, f"bad DoQ frame len {len(raw)} vs {rlen + 2}"
            return raw[2:]

    cfg = QuicConfiguration(is_client=True, alpn_protocols=["doq"], server_name="dns.omega.test")
    cfg.load_verify_locations(cafile=ca_pem)

    # 2. Persistent multi-stream session (3 queries: A, AAAA, NXDOMAIN) + mid-session garbage 1-RTT packet
    async with connect(host, port, configuration=cfg, create_protocol=DoqProto) as proto:
        r1 = await proto.query(build_query(0, "api.omega.test", 1))
        assert parse_header(r1)[0] == 0 and extract_first_rdata(r1) == bytes([198, 51, 100, 42])

        # Inject a garbage 1-RTT packet from the same client socket; server must ignore it and keep serving
        proto._transport.sendto(b"\x40" + b"\xde\xad\xbe\xef" * 10, proto._quic._network_paths[0].addr)
        await asyncio.sleep(0.05)

        r2 = await proto.query(build_query(0, "api.omega.test", 28))
        assert parse_header(r2)[0] == 0 and extract_first_rdata(r2) == socket.inet_pton(socket.AF_INET6, "2001:db8::42")

        r3 = await proto.query(build_query(0, "missing.omega.test", 1))
        qid, qr, aa, rcode, qd, an = parse_header(r3)
        assert (qid, qr, aa, rcode, an) == (0, 1, 1, 3, 0)
        print(f"PASS ext_doq_{label}_3streams_and_garbage_resilience")

    # 3. Adversarial non-zero QID (0x1234) -> server MUST close with RFC 9250 DOQ_PROTOCOL_ERROR (0x2)
    async with connect(host, port, configuration=cfg, create_protocol=DoqProto) as proto2:
        bad_q = build_query(0x1234, "api.omega.test", 1)
        sid = proto2._quic.get_next_available_stream_id(is_unidirectional=False)
        proto2._quic.send_stream_data(sid, struct.pack("!H", len(bad_q)) + bad_q, end_stream=True)
        proto2.transmit()
        await asyncio.wait_for(proto2.closed_ev.wait(), timeout=4.0)
        assert proto2.closed_error == 2, f"expected DOQ_PROTOCOL_ERROR (2), got {proto2.closed_error}"
        print(f"PASS ext_doq_{label}_nonzero_qid_protocol_error")


def main():
    mode = sys.argv[1]
    if mode == "udp4":
        test_udp(int(sys.argv[2]), False)
    elif mode == "udp6":
        test_udp(int(sys.argv[2]), True)
    elif mode == "tcp4":
        test_tcp(int(sys.argv[2]))
    elif mode == "dot":
        test_dot(int(sys.argv[2]), sys.argv[3] == "v6", sys.argv[4], sys.argv[5])
    elif mode == "doq":
        asyncio.run(test_doq_async(int(sys.argv[2]), sys.argv[3] == "v6", sys.argv[4], sys.argv[5]))
    elif mode == "emit_q":
        q = build_query(0, sys.argv[2], int(sys.argv[3]))
        if sys.argv[4] == "b64":
            sys.stdout.write(base64.urlsafe_b64encode(q).rstrip(b"=").decode("ascii"))
        else:
            sys.stdout.buffer.write(q)
    elif mode == "verify_a":
        raw = sys.stdin.buffer.read()
        qid, qr, aa, rcode, qd, an = parse_header(raw)
        assert (qr, aa, rcode, an) == (1, 1, 0, 1), f"bad DoH A header: {(qid, qr, aa, rcode, an)}"
        assert extract_first_rdata(raw) == bytes([198, 51, 100, 42])
    else:
        raise SystemExit(f"unknown mode: {mode}")


if __name__ == "__main__":
    main()
