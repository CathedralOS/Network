"""Independent RFC 9220 test peer. Run only on isolated loopback."""
import asyncio
import sys

from aioquic.asyncio import QuicConnectionProtocol, serve
from aioquic.h3.connection import H3Connection, Setting
from aioquic.h3.events import HeadersReceived, DataReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import ProtocolNegotiated
from wsproto.connection import Connection, ConnectionType
from wsproto.events import TextMessage, BytesMessage, CloseConnection, Ping, Pong


SCENARIO = sys.argv[2]


class Negotiation(H3Connection):
    def _get_local_settings(self):
        settings = super()._get_local_settings()
        if SCENARIO == "omit":
            del settings[Setting.ENABLE_CONNECT_PROTOCOL]
        elif SCENARIO == "zero":
            settings[Setting.ENABLE_CONNECT_PROTOCOL] = 0
        return settings


class Peer(QuicConnectionProtocol):
    pages = 0
    attempts = 0
    http = None
    socket = None
    binary = b""

    def quic_event_received(self, event):
        if isinstance(event, ProtocolNegotiated):
            assert event.alpn_protocol == "h3"
            self.http = Negotiation(self._quic)
            print("h3", flush=True)
        if not self.http:
            return
        for message in self.http.handle_event(event):
            if isinstance(message, HeadersReceived):
                assert message.stream_id == 0 and self.socket is None
                if SCENARIO == "browser" and (b":method", b"GET") in message.headers:
                    assert (b":path", b"/page") in message.headers
                    assert (b":authority", b"fixture.test:35461") in message.headers
                    Peer.pages += 1
                    expected = [b"other=private; token=opened"] if Peer.pages == 4 else []
                    assert [value for name, value in message.headers if name == b"cookie"] == expected, message.headers
                    print("page", flush=True)
                    self.http.send_headers(0, [(b":status", b"200"), (b"content-type", b"text/html"),
                                               (b"set-cookie", b"token=seed; Path=/; Secure; HttpOnly"),
                                               (b"set-cookie", b"other=private; Path=/page; Secure")])
                    self.http.send_data(0, b"page", end_stream=True)
                    self.transmit()
                    return
                assert not message.stream_ended
                Peer.attempts += 1
                credentials = [(b"cookie", b"token=seed")] if SCENARIO == "browser" and Peer.attempts > 2 else []
                choice = [(b"sec-websocket-protocol", b"chat.v2")]
                selecting = SCENARIO == "browser" and Peer.attempts in (2, 5, 6, 7, 8)
                assert message.headers == [
                    (b":method", b"CONNECT"), (b":protocol", b"websocket"), (b":scheme", b"https"),
                    (b":authority", b"fixture.test:35461"), (b":path", b"/echo"),
                    (b"origin", b"https://fixture.test:35461"), (b"sec-websocket-version", b"13"),
                ] + credentials + (choice if selecting else []), message.headers
                print("connect", flush=True)
                self.socket = Connection(ConnectionType.SERVER)
                headers = [(b":status", b"200")]
                if SCENARIO == "browser":
                    if Peer.attempts == 3:
                        headers = [(b":status", b"302"), (b"location", b"/never")]
                    if Peer.attempts == 4:
                        headers.extend([(b"content-type", b"text/plain")] * 2)
                    if Peer.attempts in (2, 8):
                        headers.extend(choice)
                    if Peer.attempts == 5:
                        headers.append((b"sec-websocket-protocol", b"Chat.v2"))
                    if Peer.attempts == 6:
                        headers.extend(choice * 2)
                    # Attempt 7 deliberately omits a required selection.
                    value = {8: b"seed", 9: b"opened"}.get(Peer.attempts, b"denied")
                    headers.append((b"set-cookie", b"token=" + value + b"; Path=/; Secure; HttpOnly"))
                if SCENARIO == "silent":
                    return
                if SCENARIO == "redirect":
                    headers = [(b":status", b"302"), (b"location", b"https://other.test/")]
                if SCENARIO == "declared":
                    headers.append((b"content-length", b"0"))
                if SCENARIO == "extension":
                    headers.append((b"sec-websocket-extensions", b"permessage-deflate"))
                if SCENARIO == "accept":
                    headers.append((b"sec-websocket-accept", b"unexpected"))
                self.http.send_headers(0, headers)
            elif isinstance(message, DataReceived):
                assert message.stream_id == 0
                self.socket.receive_data(message.data)
                for incoming in self.socket.events():
                    self.received(incoming)
                if message.stream_ended:
                    print("fin", flush=True)
        self.transmit()

    def received(self, event):
        if isinstance(event, TextMessage):
            assert event.data == "first" and event.message_finished
            print("text", flush=True)
            if SCENARIO in ("remote", "browser"):
                close = self.socket.send(CloseConnection(code=1001, reason="leaving"))
                self.http.send_data(0, close, end_stream=True)
                return
            malformed = {
                "oversize": b"\x82\x7e\x10\x01",
                "masked": b"\x81\x80\x00\x00\x00\x00",
                "partial": b"\x81\x03ab",
                "utf8": b"\x81\x01\xff",
            }
            if SCENARIO in malformed:
                self.http.send_data(0, malformed[SCENARIO], end_stream=SCENARIO == "partial")
                return
            data = self.socket.send(TextMessage("fi", message_finished=False))
            data += self.socket.send(Ping(b"probe"))
            data += self.socket.send(TextMessage("rst"))
            for octet in data:
                self.http.send_data(0, bytes([octet]), end_stream=False)
        elif isinstance(event, Pong):
            assert event.payload == b"probe"
            print("pong", flush=True)
        elif isinstance(event, BytesMessage):
            self.binary += bytes(event.data)
            if event.message_finished:
                assert self.binary == bytes(4095) + b"\xff"
                print("binary", flush=True)
                data = self.socket.send(BytesMessage(self.binary))
                self.http.send_data(0, data, end_stream=False)
        elif isinstance(event, CloseConnection):
            print("close", flush=True)
            if SCENARIO in ("remote", "browser"):
                assert event.code == 1001 and event.reason == "leaving"
            else:
                assert event.code == 1000
                self.http.send_data(0, self.socket.send(event.response()), end_stream=True)
        else:
            raise AssertionError(event)


async def main():
    config = QuicConfiguration(is_client=False, alpn_protocols=["h3"])
    if SCENARIO == "credit":
        config.max_stream_data = 256
    config.load_cert_chain("cert.pem", "key.pem")
    await serve(sys.argv[1], 35461, configuration=config, create_protocol=Peer)
    print("ready", flush=True)
    await asyncio.Future()


asyncio.run(main())
