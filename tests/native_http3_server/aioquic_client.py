#!/usr/bin/env python3
"""Independent external aioquic HTTP/3 client for live verification of
Network's 100% pure-Omega static HTTP/3 over QUIC v1 server.

Exercises:
  1. Adversarial short (< 1200B) UDP Initial packet (RFC 9000 §14.1 anti-amplification)
     + garbage short-header 1-RTT packet (must NOT crash server or elicit response)
  2. Strict X.509 CA verification (cafile=ca.pem, SNI=h3.native.test, ALPN=h3)
  3. Persistent single-connection multi-stream HTTP/3 requests:
     - GET /health -> 200, x-server: omega-h3-native, body == "ok-h3-native"
     - POST /echo -> 200, exact 2048-byte deterministic body echo
     - GET /big -> 200, exact 6144-byte multi-packet streaming response
     - POST /grpc.Test/Ping -> 200, application/grpc, 7B gRPC frame + grpc-status: 0 trailer
     - GET /notfound -> 404, body == "not-found"
"""
import asyncio
import socket
import ssl
import sys
from typing import Dict, List, Tuple

from aioquic.asyncio.client import connect
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived, H3Event
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import QuicEvent
import aioquic.tls as aioquic_tls

# aioquic 0.9.x supports ECDSA_SECP384R1_SHA384 verification but omits it from its default list.
_orig_tls_init = aioquic_tls.Context.__init__


def _tls_init_with_p384(self, *args, **kwargs):
    _orig_tls_init(self, *args, **kwargs)
    if (
        hasattr(self, "_signature_algorithms")
        and aioquic_tls.SignatureAlgorithm.ECDSA_SECP384R1_SHA384
        not in self._signature_algorithms
    ):
        self._signature_algorithms.append(
            aioquic_tls.SignatureAlgorithm.ECDSA_SECP384R1_SHA384
        )


aioquic_tls.Context.__init__ = _tls_init_with_p384


class H3TestClient(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._http = H3Connection(self._quic)
        self._waiters: Dict[int, asyncio.Future] = {}
        self._headers: Dict[int, List[Tuple[bytes, bytes]]] = {}
        self._trailers: Dict[int, List[Tuple[bytes, bytes]]] = {}
        self._bodies: Dict[int, bytearray] = {}

    def quic_event_received(self, event: QuicEvent) -> None:
        for h3_ev in self._http.handle_event(event):
            self._handle_h3(h3_ev)

    def _handle_h3(self, event: H3Event) -> None:
        if isinstance(event, HeadersReceived):
            sid = event.stream_id
            if sid not in self._headers:
                self._headers[sid] = list(event.headers)
                self._bodies[sid] = bytearray()
            else:
                self._trailers[sid] = list(event.headers)
            if event.stream_ended and sid in self._waiters and not self._waiters[sid].done():
                self._waiters[sid].set_result(
                    (self._headers[sid], bytes(self._bodies[sid]), self._trailers.get(sid, []))
                )
        elif isinstance(event, DataReceived):
            sid = event.stream_id
            self._bodies.setdefault(sid, bytearray()).extend(event.data)
            if event.stream_ended and sid in self._waiters and not self._waiters[sid].done():
                self._waiters[sid].set_result(
                    (self._headers.get(sid, []), bytes(self._bodies[sid]), self._trailers.get(sid, []))
                )

    async def request(
        self,
        method: str,
        path: str,
        authority: str,
        body: bytes = b"",
        extra_headers: List[Tuple[bytes, bytes]] = (),
    ) -> Tuple[List[Tuple[bytes, bytes]], bytes, List[Tuple[bytes, bytes]]]:
        sid = self._quic.get_next_available_stream_id()
        fut = asyncio.get_running_loop().create_future()
        self._waiters[sid] = fut
        hdrs = [
            (b":method", method.encode("ascii")),
            (b":scheme", b"https"),
            (b":authority", authority.encode("ascii")),
            (b":path", path.encode("ascii")),
        ] + list(extra_headers)
        self._http.send_headers(stream_id=sid, headers=hdrs, end_stream=(len(body) == 0))
        if body:
            self._http.send_data(stream_id=sid, data=body, end_stream=True)
        self.transmit()
        return await asyncio.wait_for(fut, timeout=8.0)


def send_adversarial_probes(host: str, port: int) -> None:
    fam = socket.AF_INET6 if ":" in host else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_DGRAM)
    s.settimeout(0.15)
    try:
        # 1. Undersized (< 1200B) QUIC Initial packet — MUST be refused (RFC 9000 §14.1).
        short_init = bytes([0xC0, 0x00, 0x00, 0x00, 0x01, 0x08]) + b"\x11" * 194
        s.sendto(short_init, (host, port))
        # 2. Random short-header 1-RTT packet — MUST be ignored without reply.
        garbage_1rtt = bytes([0x40]) + b"\xAA" * 48
        s.sendto(garbage_1rtt, (host, port))
        try:
            resp, _ = s.recvfrom(2048)
            raise RuntimeError(f"server unexpectedly answered adversarial UDP probe ({len(resp)} bytes)")
        except TimeoutError:
            pass
    finally:
        s.close()


def make_pattern(n: int) -> bytes:
    return bytes(((i % 251) + 1) for i in range(n))


async def run_client(host: str, port: int, ca_pem: str, probe_adv: bool) -> None:
    if probe_adv:
        send_adversarial_probes(host, port)

    cfg = QuicConfiguration(
        is_client=True,
        alpn_protocols=H3_ALPN,
        server_name="h3.native.test",
        verify_mode=ssl.CERT_REQUIRED,
    )
    cfg.load_verify_locations(cafile=ca_pem)
    authority = f"h3.native.test:{port}"

    async with connect(host, port, configuration=cfg, create_protocol=H3TestClient) as proto:
        # 1. GET /health
        h1, b1, t1 = await proto.request("GET", "/health", authority)
        hd1 = dict(h1)
        assert hd1.get(b":status") == b"200", f"GET /health status={hd1}"
        assert hd1.get(b"x-server") == b"omega-h3-native", f"GET /health headers={hd1}"
        assert b1 == b"ok-h3-native", f"GET /health body={b1!r}"

        # 2. POST /echo (2048B deterministic payload)
        echo_in = make_pattern(2048)
        h2, b2, _ = await proto.request("POST", "/echo", authority, body=echo_in)
        assert dict(h2).get(b":status") == b"200", f"POST /echo status={h2}"
        assert b2 == echo_in, f"POST /echo mismatch len={len(b2)}"

        # 3. GET /big (6144B multi-packet streaming response)
        h3, b3, _ = await proto.request("GET", "/big", authority)
        assert dict(h3).get(b":status") == b"200", f"GET /big status={h3}"
        assert b3 == make_pattern(6144), f"GET /big mismatch len={len(b3)}"

        # 4. POST /grpc.Test/Ping (gRPC 5B frame + trailing HEADERS grpc-status: 0)
        grpc_req = b"\x00\x00\x00\x00\x04ping"
        h4, b4, t4 = await proto.request(
            "POST",
            "/grpc.Test/Ping",
            authority,
            body=grpc_req,
            extra_headers=[(b"content-type", b"application/grpc")],
        )
        hd4 = dict(h4)
        td4 = dict(t4)
        assert hd4.get(b":status") == b"200", f"gRPC status={hd4}"
        assert hd4.get(b"content-type") == b"application/grpc", f"gRPC ct={hd4}"
        assert b4 == b"\x00\x00\x00\x00\x02OK", f"gRPC body={b4!r}"
        assert td4.get(b"grpc-status") == b"0", f"gRPC trailers={td4}"

        # 5. GET /notfound -> 404
        h5, b5, _ = await proto.request("GET", "/notfound", authority)
        assert dict(h5).get(b":status") == b"404", f"404 status={h5}"
        assert b5 == b"not-found", f"404 body={b5!r}"

        # Clean QUIC CONNECTION_CLOSE so server immediately finishes this connection slot.
        proto.close()
        await asyncio.sleep(0.05)

    print(f"AIOQUIC_CLIENT_OK host={host} port={port} streams=5", flush=True)


def main() -> int:
    if len(sys.argv) < 4:
        print("usage: aioquic_client.py <host> <port> <ca.pem> [--adv]", file=sys.stderr)
        return 2
    host, port_s, ca_pem = sys.argv[1:4]
    probe_adv = "--adv" in sys.argv[4:]
    asyncio.run(run_client(host, int(port_s), ca_pem, probe_adv))
    return 0


if __name__ == "__main__":
    sys.exit(main())
