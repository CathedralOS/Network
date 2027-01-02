#!/usr/bin/env python3
"""Independent local-loopback aioquic HTTP/3 server for live verification of
100% pure-Omega `hosted/native_http3` (zero libquiche, zero OpenSSL, zero libc)."""

import asyncio
import os
import sys

from aioquic.asyncio import QuicConnectionProtocol, serve
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import QuicEvent
from aioquic.quic.packet import QuicProtocolVersion
from aioquic import tls as _aioquic_tls
from cryptography.hazmat.primitives.asymmetric import ec as _ec

# Debian's aioquic 0.9.x already implements ECDSA_SECP384R1_SHA384 in SIGNATURE_ALGORITHMS
# and signature_algorithm_params() but omitted ec.SECP384R1 from _signature_algorithms_for_private_key().
_orig_sig_algs = _aioquic_tls.Context._signature_algorithms_for_private_key


def _sig_algs_with_p384(self):
    algs = _orig_sig_algs(self)
    if (
        not algs
        and isinstance(self.certificate_private_key, _ec.EllipticCurvePrivateKey)
        and isinstance(self.certificate_private_key.curve, _ec.SECP384R1)
    ):
        return [_aioquic_tls.SignatureAlgorithm.ECDSA_SECP384R1_SHA384]
    return algs


_aioquic_tls.Context._signature_algorithms_for_private_key = _sig_algs_with_p384

HELLO_BODY = b"hello-pure-omega-http3"


class H3TestProtocol(QuicConnectionProtocol):
    def __init__(self, *args, do_key_update: bool = False, **kwargs):
        super().__init__(*args, **kwargs)
        self._http = None
        self._do_key_update = do_key_update
        self._conn_requests = 0
        self._pending = {}

    def _finish_request(self, stream_id: int) -> None:
        req = self._pending.pop(stream_id, None)
        if req is None:
            return
        headers, body = req
        method = headers.get(b":method", b"")
        path = headers.get(b":path", b"")
        token = headers.get(b"x-client-token", b"")

        if method == b"GET" and path == b"/hello":
            self._http.send_headers(
                stream_id=stream_id,
                headers=[
                    (b":status", b"200"),
                    (b"content-type", b"text/plain"),
                    (b"content-length", str(len(HELLO_BODY)).encode()),
                ],
            )
            if self._do_key_update:
                self.transmit()
                self._quic.request_key_update()
            self._http.send_data(stream_id=stream_id, data=HELLO_BODY, end_stream=True)
        elif method == b"HEAD" and path == b"/hello":
            self._http.send_headers(
                stream_id=stream_id,
                headers=[
                    (b":status", b"200"),
                    (b"content-type", b"text/plain"),
                    (b"content-length", str(len(HELLO_BODY)).encode()),
                ],
                end_stream=True,
            )
        elif method == b"POST" and path == b"/upload":
            reply = f"uploaded:{len(body)}:{token.decode('ascii', errors='replace')}".encode("ascii")
            self._http.send_headers(
                stream_id=stream_id,
                headers=[
                    (b":status", b"201"),
                    (b"content-length", str(len(reply)).encode()),
                ],
            )
            self._http.send_data(stream_id=stream_id, data=reply, end_stream=True)
        elif method == b"PUT" and path == b"/put":
            reply = f"put:{len(body)}".encode("ascii")
            self._http.send_headers(
                stream_id=stream_id,
                headers=[
                    (b":status", b"200"),
                    (b"content-length", str(len(reply)).encode()),
                ],
            )
            self._http.send_data(stream_id=stream_id, data=reply, end_stream=True)
        elif method == b"DELETE" and path == b"/item":
            self._http.send_headers(
                stream_id=stream_id,
                headers=[(b":status", b"204")],
                end_stream=True,
            )
        elif method == b"GET" and path == b"/conn":
            self._conn_requests += 1
            reply = f"h3-req:{self._conn_requests}".encode("ascii")
            self._http.send_headers(
                stream_id=stream_id,
                headers=[
                    (b":status", b"200"),
                    (b"content-length", str(len(reply)).encode()),
                ],
            )
            self._http.send_data(stream_id=stream_id, data=reply, end_stream=True)
        elif method == b"GET" and path == b"/large":
            large_body = bytes(((i * 37) + 11) & 0xFF for i in range(24576))
            self._http.send_headers(
                stream_id=stream_id,
                headers=[
                    (b":status", b"200"),
                    (b"content-type", b"application/octet-stream"),
                    (b"content-length", str(len(large_body)).encode()),
                ],
            )
            self._http.send_data(stream_id=stream_id, data=large_body, end_stream=True)
        elif method == b"POST" and path == b"/echo":
            echo_bytes = bytes(body)
            self._http.send_headers(
                stream_id=stream_id,
                headers=[
                    (b":status", b"200"),
                    (b"content-type", b"application/octet-stream"),
                    (b"content-length", str(len(echo_bytes)).encode()),
                ],
            )
            self._http.send_data(stream_id=stream_id, data=echo_bytes, end_stream=True)
        else:
            self._http.send_headers(
                stream_id=stream_id,
                headers=[(b":status", b"404")],
                end_stream=True,
            )
        self.transmit()

    def quic_event_received(self, event: QuicEvent) -> None:
        if self._http is None:
            self._http = H3Connection(self._quic)
        for h3_event in self._http.handle_event(event):
            if isinstance(h3_event, HeadersReceived):
                self._pending[h3_event.stream_id] = (dict(h3_event.headers), bytearray())
                if h3_event.stream_ended:
                    self._finish_request(h3_event.stream_id)
            elif isinstance(h3_event, DataReceived):
                if h3_event.stream_id in self._pending:
                    self._pending[h3_event.stream_id][1].extend(h3_event.data)
                    if h3_event.stream_ended:
                        self._finish_request(h3_event.stream_id)


async def run_server(
    cert_path: str,
    key_path: str,
    port_file: str,
    retry: bool,
    key_update: bool,
    v1_only: bool,
    allow_0rtt: bool,
) -> None:
    cfg = QuicConfiguration(
        is_client=False,
        alpn_protocols=H3_ALPN,
    )
    if v1_only:
        cfg.supported_versions = [QuicProtocolVersion.VERSION_1]
    cfg.load_cert_chain(cert_path, key_path)
    tickets = {}

    def create_protocol(*args, **kwargs):
        return H3TestProtocol(*args, do_key_update=key_update, **kwargs)

    def save_ticket(ticket) -> None:
        tickets[ticket.ticket] = ticket

    def fetch_ticket(ticket_id: bytes):
        return tickets.get(ticket_id)

    server = await serve(
        "127.0.0.1",
        0,
        configuration=cfg,
        create_protocol=create_protocol,
        retry=retry,
        session_ticket_handler=save_ticket if allow_0rtt else None,
        session_ticket_fetcher=fetch_ticket if allow_0rtt else None,
    )
    sock = server._transport.get_extra_info("socket")
    bound_port = sock.getsockname()[1]
    tmp_file = port_file + ".tmp"
    with open(tmp_file, "w", encoding="ascii") as handle:
        handle.write(f"{bound_port}\n")
    os.replace(tmp_file, port_file)

    try:
        await asyncio.sleep(60.0)
    finally:
        server.close()


def main() -> None:
    if len(sys.argv) < 4:
        sys.stderr.write("usage: aioquic_server.py CERT_PEM KEY_PEM PORT_FILE [--retry] [--key-update] [--v1-only] [--0rtt]\n")
        sys.exit(2)
    flags = set(sys.argv[4:])
    asyncio.run(
        run_server(
            sys.argv[1],
            sys.argv[2],
            sys.argv[3],
            "--retry" in flags,
            "--key-update" in flags,
            "--v1-only" in flags,
            "--0rtt" in flags,
        )
    )


if __name__ == "__main__":
    main()
