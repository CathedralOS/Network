#!/usr/bin/env python3
"""Generate an independent multi-protocol PCAP on non-standard ports for
heuristic classification and provenance differential tests."""
import struct
import sys

PCAP_GLOBAL_HDR = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)


def ip_checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data)//2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def eth_ipv4_tcp(src_port: int, dst_port: int, payload: bytes, seq: int = 1000) -> bytes:
    src_ip = bytes([192, 0, 2, 10])
    dst_ip = bytes([198, 51, 100, 20])
    tcp_hdr = struct.pack("!HHIIBBHHH", src_port, dst_port, seq, 1, 0x50, 0x18, 65535, 0, 0)
    pseudo = src_ip + dst_ip + struct.pack("!BBH", 0, 6, len(tcp_hdr) + len(payload))
    ck = ip_checksum(pseudo + tcp_hdr + payload)
    tcp_hdr = struct.pack("!HHIIBBHHH", src_port, dst_port, seq, 1, 0x50, 0x18, 65535, ck, 0)
    total_len = 20 + len(tcp_hdr) + len(payload)
    ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total_len, 1, 0x4000, 64, 6, 0, src_ip, dst_ip)
    ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total_len, 1, 0x4000, 64, 6, ip_checksum(ip_hdr), src_ip, dst_ip)
    eth = b"\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00"
    return eth + ip_hdr + tcp_hdr + payload


def eth_ipv4_udp(src_port: int, dst_port: int, payload: bytes) -> bytes:
    src_ip = bytes([192, 0, 2, 10])
    dst_ip = bytes([198, 51, 100, 20])
    udp_len = 8 + len(payload)
    udp_hdr = struct.pack("!HHHH", src_port, dst_port, udp_len, 0)
    total_len = 20 + udp_len
    ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total_len, 2, 0x4000, 64, 17, 0, src_ip, dst_ip)
    ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total_len, 2, 0x4000, 64, 17, ip_checksum(ip_hdr), src_ip, dst_ip)
    eth = b"\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00"
    return eth + ip_hdr + udp_hdr + payload


def build_tls_client_hello_alpn(alpn: bytes) -> bytes:
    alpn_ext_body = struct.pack("!HB", len(alpn) + 1, len(alpn)) + alpn
    exts = struct.pack("!HH", 0x0010, len(alpn_ext_body)) + alpn_ext_body
    ch_body = b"\x03\x03" + (b"\x11" * 32) + b"\x00" + b"\x00\x02\x13\x01" + b"\x01\x00" + struct.pack("!H", len(exts)) + exts
    hs = b"\x01" + struct.pack("!I", len(ch_body))[1:] + ch_body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def main(out_path: str) -> None:
    frames = [
        # 1. TLS ClientHello with ALPN "h2" on non-standard TCP port 8443
        eth_ipv4_tcp(50001, 8443, build_tls_client_hello_alpn(b"h2")),
        # 2. HTTP/2 preface on non-standard TCP port 19000
        eth_ipv4_tcp(50002, 19000, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"),
        # 3. SSH-2.0 banner on non-standard TCP port 2222
        eth_ipv4_tcp(50003, 2222, b"SSH-2.0-OpenSSH_9.6p1\r\n"),
        # 4. HTTP/1.1 request on non-standard TCP port 9000
        eth_ipv4_tcp(50004, 9000, b"GET /api/v2/items HTTP/1.1\r\nHost: local\r\n\r\n"),
        # 5. HTTP/1.1 101 Switching Protocols -> WebSocket upgrade on flow 4
        eth_ipv4_tcp(9000, 50004, b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"),
        # 6. PostgreSQL v3 StartupMessage on non-standard TCP port 15432
        eth_ipv4_tcp(50005, 15432, struct.pack("!II", 18, 0x00030000) + b"user\x00pg\x00\x00\x00"),
        # 7. Redis RESP array command on non-standard TCP port 16379
        eth_ipv4_tcp(50006, 16379, b"*2\r\n$3\r\nGET\r\n$3\r\nkey\r\n"),
        # 8. MQTT v5 CONNECT on non-standard TCP port 11883
        eth_ipv4_tcp(50007, 11883, b"\x10\x0c\x00\x04MQTT\x05\x02\x00\x3c\x00\x00"),
        # 9. QUIC v1 Initial on non-standard UDP port 14433
        eth_ipv4_udp(51001, 14433, b"\xc3\x00\x00\x00\x01\x08" + bytes(range(1, 9)) + b"\x04\x09\x0a\x0b\x0c" + b"\x00" * 16),
        # 10. STUN Binding Request on non-standard UDP port 13478
        eth_ipv4_udp(51002, 13478, b"\x00\x01\x00\x00\x21\x12\xa4\x42" + bytes(range(12))),
        # 11. WireGuard Handshake Initiation (148 bytes) on non-standard UDP port 51821
        eth_ipv4_udp(51003, 51821, b"\x01\x00\x00\x00" + b"\xaa" * 144),
        # 12. UDP DNS query on non-standard UDP port 15353
        eth_ipv4_udp(51004, 15353, b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x04test\x00\x00\x01\x00\x01"),
        # 13. Opaque payload on TCP port 443 (tests heuristic=unknown vs --port-fallback=port)
        eth_ipv4_tcp(50008, 443, b"\xde\xad\xbe\xef\x01\x02\x03\x04"),
    ]
    with open(out_path, "wb") as f:
        f.write(PCAP_GLOBAL_HDR)
        for idx, frame in enumerate(frames, 1):
            f.write(struct.pack("<IIII", 1700000000 + idx, 0, len(frame), len(frame)))
            f.write(frame)


if __name__ == "__main__":
    main(sys.argv[1])
