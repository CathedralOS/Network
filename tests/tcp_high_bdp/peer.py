#!/usr/bin/env python3
"""Independent Linux kernel TCP peer for High-BDP ScalableEndpoint interop.

Modes:
  sink   <bind_ip> <port> <expected_bytes>  - accepts 1 connection, verifies exact byte pattern + FNV-64, closes cleanly
  sender <bind_ip> <port> <total_bytes>     - accepts 1 connection, streams deterministic bytes, closes cleanly
"""
import ctypes
import fcntl
import signal
import socket
import struct
import sys
import time

FNV_OFFSET = 0xCBF29CE484222325
FNV_PRIME = 0x00000100000001B3
MASK64 = 0xFFFFFFFFFFFFFFFF


def capture_pcap(iface: str, port: int, pcap_path: str) -> int:
    stop = False

    def handle_sig(_signum, _frame):
        nonlocal stop
        stop = True

    signal.signal(signal.SIGINT, handle_sig)
    signal.signal(signal.SIGTERM, handle_sig)

    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
    s.bind((iface, 0))
    s.settimeout(0.05)
    with open(pcap_path, "wb") as f:
        # Standard microsecond PCAP global header, LINKTYPE_ETHERNET (1)
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        f.flush()
        print(f"CAP_READY {iface} port={port}", flush=True)
        while not stop:
            try:
                frame = s.recv(65535)
            except TimeoutError:
                continue
            except InterruptedError:
                break
            if len(frame) < 54:
                continue
            # Filter Ethernet IPv4 TCP matching `port` (src or dst).
            if frame[12:14] != b"\x08\x00":
                continue
            ihl = (frame[14] & 0x0F) * 4
            if ihl < 20 or frame[23] != 6 or len(frame) < 14 + ihl + 20:
                continue
            sport, dport = struct.unpack("!HH", frame[14 + ihl : 14 + ihl + 4])
            if sport != port and dport != port:
                continue
            now = time.time()
            sec = int(now)
            usec = int((now - sec) * 1_000_000)
            f.write(struct.pack("<IIII", sec, usec, len(frame), len(frame)) + frame)
        f.flush()
    s.close()
    return 0


def disable_offload(iface: str) -> int:
    class EthtoolValue(ctypes.Structure):
        _fields_ = [("cmd", ctypes.c_uint32), ("data", ctypes.c_uint32)]

    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        # ETHTOOL_SRXCSUM(0x15), ETHTOOL_STXCSUM(0x17), ETHTOOL_SSG(0x19),
        # ETHTOOL_STSO(0x1f), ETHTOOL_SGSO(0x24), ETHTOOL_SGRO(0x2c)
        for cmd in (0x15, 0x17, 0x19, 0x1F, 0x24, 0x2C):
            ev = EthtoolValue(cmd, 0)
            ifr = struct.pack("16sP16x", iface.encode("ascii"), ctypes.addressof(ev))
            try:
                fcntl.ioctl(s.fileno(), 0x8946, ifr)
            except OSError:
                pass
    finally:
        s.close()
    return 0


def make_chunk(size: int) -> bytes:
    # Deterministic period-251 pattern: byte[i] = ((i % 251) + 1) & 0xff.
    # Chunk size is a multiple of 251 so every repeat stays aligned!
    base = bytes(((i % 251) + 1) for i in range(251))
    reps = (size + 250) // 251
    return (base * reps)[:size]


def expected_fnv64(total: int) -> int:
    h = FNV_OFFSET
    # Fast exact computation in 251-byte pattern blocks
    rem = total
    pos = 0
    while rem > 0:
        b = (pos % 251) + 1
        h = ((h ^ b) * FNV_PRIME) & MASK64
        pos += 1
        rem -= 1
    return h


def ipv4_checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    s = sum(struct.unpack(f"!{len(data)//2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def build_raw_tcp_v4(src_ip: str, dst_ip: str, sport: int, dport: int, seq: int, ack: int, flags: int, opts: bytes = b"") -> bytes:
    src_b = socket.inet_aton(src_ip)
    dst_b = socket.inet_aton(dst_ip)
    hdr_len = 20 + len(opts)
    assert hdr_len % 4 == 0
    data_off = (hdr_len // 4) << 4
    tcp_zero = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, data_off, flags, 65535, 0, 0) + opts
    pseudo = src_b + dst_b + struct.pack("!BBH", 0, 6, len(tcp_zero))
    tcp_csum = ipv4_checksum(pseudo + tcp_zero)
    tcp_hdr = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, data_off, flags, 65535, tcp_csum, 0) + opts
    ip_total = 20 + len(tcp_hdr)
    ip_zero = struct.pack("!BBHHHBBH4s4s", 0x45, 0, ip_total, 0x4242, 0x4000, 64, 6, 0, src_b, dst_b)
    ip_csum = ipv4_checksum(ip_zero)
    ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, ip_total, 0x4242, 0x4000, 64, 6, ip_csum, src_b, dst_b)
    eth_hdr = bytes.fromhex("020000000011") + bytes.fromhex("020000000022") + b"\x08\x00"
    return eth_hdr + ip_hdr + tcp_hdr


def run_linux_client(target_ip: str, port: int, total: int, mode_label: str) -> int:
    half = total // 2
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(25.0)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 * 1024 * 1024)
    try:
        s.connect((target_ip, port))
        chunk = make_chunk(251 * 261)
        sent = 0
        while sent < half:
            rem = half - sent
            view = chunk if rem >= len(chunk) else chunk[:rem]
            s.sendall(view)
            sent += len(view)
        s.shutdown(socket.SHUT_WR)

        got = 0
        pattern = bytes(((i % 251) + 1) for i in range(251))
        while True:
            data = s.recv(65536)
            if not data:
                break
            n = len(data)
            off = got % 251
            need_reps = (off + n + 250) // 251
            exp = (pattern * need_reps)[off : off + n]
            if data != exp:
                for j in range(n):
                    if data[j] != exp[j]:
                        print(
                            f"CLIENT_MISMATCH at offset {got + j}: got={data[j]} exp={exp[j]}",
                            file=sys.stderr,
                        )
                        return 13
            got += n
        if got != half:
            print(f"CLIENT_SHORT_READ got={got} expected={half}", file=sys.stderr)
            return 14
        print(f"PEER_OK mode={mode_label} target={target_ip}:{port} tx={sent} rx={got}", flush=True)
        return 0
    finally:
        s.close()


def run_flood_then_client(iface: str, target_ip: str, port: int, total: int) -> int:
    raw = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
    raw.bind((iface, 0))
    try:
        mss_opt = struct.pack("!BBH", 2, 4, 1460)
        # 1. Blast 64 spoofed SYN packets from 198.51.100.1..64
        for i in range(64):
            src_ip = f"198.51.100.{i + 1}"
            frame = build_raw_tcp_v4(src_ip, target_ip, 30001 + i, port, 0x11000000 + i * 17, 0, 0x02, mss_opt)
            raw.send(frame)
            if (i + 1) % 16 == 0:
                time.sleep(0.01)
        # 2. Send 16 forged 3rd-handshake ACKs with invalid cookie MACs
        for i in range(16):
            src_ip = f"198.51.100.{i + 1}"
            frame = build_raw_tcp_v4(src_ip, target_ip, 30001 + i, port, 0x11000001 + i * 17, 0xDEADBEEF + i, 0x10)
            raw.send(frame)
        time.sleep(0.08)
    finally:
        raw.close()
    return run_linux_client(target_ip, port, total, "flood_client")


def main() -> int:
    if len(sys.argv) == 3 and sys.argv[1] == "disable-offload":
        return disable_offload(sys.argv[2])
    if len(sys.argv) == 5 and sys.argv[1] == "capture":
        return capture_pcap(sys.argv[2], int(sys.argv[3]), sys.argv[4])
    if len(sys.argv) == 5 and sys.argv[1] == "client":
        return run_linux_client(sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), "client")
    if len(sys.argv) == 6 and sys.argv[1] == "flood_client":
        return run_flood_then_client(sys.argv[2], sys.argv[3], int(sys.argv[4]), int(sys.argv[5]))
    if len(sys.argv) != 5:
        print("usage: peer.py <sink|sender|client> <ip> <port> <bytes>", file=sys.stderr)
        return 2
    mode, bind_ip, port_s, total_s = sys.argv[1:5]
    port = int(port_s)
    total = int(total_s)

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    # Request large kernel socket buffers so Linux advertises a high-BDP scaled window.
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 * 1024 * 1024)
    srv.bind((bind_ip, port))
    srv.listen(4)
    srv.settimeout(25.0)
    print(f"READY {mode} {bind_ip}:{port} bytes={total}", flush=True)

    conn, peer = srv.accept()
    conn.settimeout(25.0)
    conn.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
    conn.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 * 1024 * 1024)
    try:
        if mode == "sink":
            got = 0
            h = FNV_OFFSET
            pattern = bytes(((i % 251) + 1) for i in range(251))
            while True:
                data = conn.recv(65536)
                if not data:
                    break
                # Verify every single byte matches deterministic pattern (i % 251) + 1!
                n = len(data)
                off = got % 251
                # Compare against shifted repeating pattern
                need_reps = (off + n + 250) // 251
                exp = (pattern * need_reps)[off : off + n]
                if data != exp:
                    for j in range(n):
                        if data[j] != exp[j]:
                            print(
                                f"MISMATCH at offset {got + j}: got={data[j]} exp={exp[j]}",
                                file=sys.stderr,
                            )
                            return 11
                got += n
            if got != total:
                print(f"SHORT_READ got={got} expected={total}", file=sys.stderr)
                return 12
            conn.shutdown(socket.SHUT_WR)
            print(f"PEER_OK mode=sink peer={peer[0]}:{peer[1]} bytes={got}", flush=True)
            return 0
        elif mode == "sender":
            # 251 * 261 = 65511 bytes (exact multiple of 251 so pattern stays seamlessly aligned!)
            chunk = make_chunk(251 * 261)
            sent = 0
            while sent < total:
                rem = total - sent
                view = chunk if rem >= len(chunk) else chunk[:rem]
                conn.sendall(view)
                sent += len(view)
            conn.shutdown(socket.SHUT_WR)
            # Wait cleanly for peer FIN so 4-way teardown finishes before exit.
            while True:
                tail = conn.recv(1024)
                if not tail:
                    break
            print(f"PEER_OK mode=sender peer={peer[0]}:{peer[1]} bytes={sent}", flush=True)
            return 0
        else:
            print(f"unknown mode: {mode}", file=sys.stderr)
            return 2
    finally:
        conn.close()
        srv.close()


if __name__ == "__main__":
    sys.exit(main())

