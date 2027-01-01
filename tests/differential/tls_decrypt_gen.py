#!/usr/bin/env python3
"""Generate independent local-loopback TLS 1.2 and TLS 1.3 captures for
differential verification of `inspect_decoded --follow 1 --tls (--keylog|--dsb)`
against TShark. Uses only local loopback sockets, openssl, nginx, and curl."""

import os
import socket
import struct
import subprocess
import sys
import threading
import time


def checksum16(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data)//2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def make_tcp_frame(src_ip, dst_ip, src_port, dst_port, seq, ack, flags, payload=b""):
    eth = b"\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00"
    tcp_hdr = struct.pack(
        "!HHIIBBHHH",
        src_port,
        dst_port,
        seq & 0xFFFFFFFF,
        ack & 0xFFFFFFFF,
        0x50,
        flags,
        65535,
        0,
        0,
    )
    pseudo = (
        socket.inet_aton(src_ip)
        + socket.inet_aton(dst_ip)
        + struct.pack("!BBH", 0, 6, len(tcp_hdr) + len(payload))
    )
    tcp_csum = checksum16(pseudo + tcp_hdr + payload)
    tcp_hdr = struct.pack(
        "!HHIIBBHHH",
        src_port,
        dst_port,
        seq & 0xFFFFFFFF,
        ack & 0xFFFFFFFF,
        0x50,
        flags,
        65535,
        tcp_csum,
        0,
    )
    total_len = 20 + len(tcp_hdr) + len(payload)
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        1,
        0,
        64,
        6,
        0,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    ip_csum = checksum16(ip_hdr)
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        1,
        0,
        64,
        6,
        ip_csum,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    return eth + ip_hdr + tcp_hdr + payload


def write_pcap(path: str, frames):
    with open(path, "wb") as handle:
        handle.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for idx, frame in enumerate(frames):
            sec = 1700000000 + (idx * 1000) // 1000000
            usec = (idx * 1000) % 1000000
            handle.write(
                struct.pack("<IIII", sec, usec, len(frame), len(frame))
            )
            handle.write(frame)


def free_port() -> int:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def record_proxied_connection(backend_port: int, pcap_path: str, client_fn):
    proxy = socket.socket()
    proxy.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    proxy.bind(("127.0.0.1", 0))
    proxy_port = proxy.getsockname()[1]
    proxy.listen(1)

    frames = []
    c_ip, s_ip = "10.0.0.1", "10.0.0.2"
    c_port, s_port = 51000, 443
    c_seq, s_seq = 1000, 2000
    lock = threading.Lock()
    frames.append(make_tcp_frame(c_ip, s_ip, c_port, s_port, c_seq, 0, 0x02))
    c_seq += 1
    frames.append(make_tcp_frame(s_ip, c_ip, s_port, c_port, s_seq, c_seq, 0x12))
    s_seq += 1
    frames.append(make_tcp_frame(c_ip, s_ip, c_port, s_port, c_seq, s_seq, 0x10))

    def proxy_worker():
        nonlocal c_seq, s_seq
        cli_conn, _ = proxy.accept()
        srv_conn = socket.create_connection(("127.0.0.1", backend_port))

        def pump(src, dst, from_client):
            nonlocal c_seq, s_seq
            try:
                while True:
                    chunk = src.recv(4096)
                    if not chunk:
                        break
                    with lock:
                        for off in range(0, len(chunk), 1400):
                            seg = chunk[off : off + 1400]
                            if from_client:
                                frames.append(
                                    make_tcp_frame(
                                        c_ip, s_ip, c_port, s_port, c_seq, s_seq, 0x18, seg
                                    )
                                )
                                c_seq += len(seg)
                            else:
                                frames.append(
                                    make_tcp_frame(
                                        s_ip, c_ip, s_port, c_port, s_seq, c_seq, 0x18, seg
                                    )
                                )
                                s_seq += len(seg)
                    dst.sendall(chunk)
            finally:
                try:
                    dst.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

        t1 = threading.Thread(target=pump, args=(cli_conn, srv_conn, True))
        t2 = threading.Thread(target=pump, args=(srv_conn, cli_conn, False))
        t1.start()
        t2.start()
        t1.join()
        t2.join()
        frames.append(make_tcp_frame(c_ip, s_ip, c_port, s_port, c_seq, s_seq, 0x11))
        c_seq += 1
        frames.append(make_tcp_frame(s_ip, c_ip, s_port, c_port, s_seq, c_seq, 0x11))
        s_seq += 1
        frames.append(make_tcp_frame(c_ip, s_ip, c_port, s_port, c_seq, s_seq, 0x10))
        cli_conn.close()
        srv_conn.close()
        proxy.close()

    worker = threading.Thread(target=proxy_worker)
    worker.start()
    client_fn(proxy_port)
    worker.join(timeout=10)
    write_pcap(pcap_path, frames)


def run_openssl_case(out_dir, cert, key, name, server_args, client_args, req):
    srv_port = free_port()
    keylog = os.path.join(out_dir, f"{name}.keys")
    pcap = os.path.join(out_dir, f"{name}.pcap")
    srv_cmd = [
        "openssl",
        "s_server",
        "-accept",
        f"127.0.0.1:{srv_port}",
        "-cert",
        cert,
        "-key",
        key,
        "-keylogfile",
        keylog,
        "-www",
        "-naccept",
        "1",
    ] + server_args
    srv = subprocess.Popen(srv_cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(40):
        try:
            probe = socket.create_connection(("127.0.0.1", srv_port), timeout=0.1)
            probe.close()
            break
        except OSError:
            time.sleep(0.05)
    # Wait: the probe used -naccept 1! Re-launch without probing or use sleep.
    srv.terminate()
    srv.wait(timeout=5)
    srv = subprocess.Popen(srv_cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.25)

    def run_client(proxy_port):
        cli_cmd = [
            "openssl",
            "s_client",
            "-connect",
            f"127.0.0.1:{proxy_port}",
            "-ign_eof",
        ] + client_args
        cli = subprocess.Popen(
            cli_cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL
        )
        cli.communicate(req.encode(), timeout=10)

    record_proxied_connection(srv_port, pcap, run_client)
    srv.wait(timeout=5)


def run_nginx_cases(out_dir, cert, key):
    import hashlib

    nginx_port = free_port()
    conf = os.path.join(out_dir, "nginx.conf")
    root = os.path.join(out_dir, "www")
    os.makedirs(root, exist_ok=True)
    with open(os.path.join(root, "hello.txt"), "wb") as f:
        f.write(b"decrypted-from-nginx-tls\n")
    compressed_body = (b"omega-tls-decrypted-gzip-object-verification-payload-" * 12) + b"\n"
    with open(os.path.join(root, "compressed.txt"), "wb") as f:
        f.write(compressed_body)
    # >1 MiB (1,310,720 B = 1.25 MiB) deterministic non-repeating payload
    large_bin = bytearray()
    blk = 0
    while len(large_bin) < 1310720:
        large_bin.extend(hashlib.sha256(f"tls-large-{blk}".encode()).digest())
        blk += 1
    with open(os.path.join(root, "large.bin"), "wb") as f:
        f.write(bytes(large_bin[:1310720]))
    # Mixed incompressible + compressible payload whose gzip output exceeds 256 KiB
    # and decoded output exceeds 420 KiB (total server stream > 1.6 MiB).
    large_gz_src = bytearray()
    for blk in range(9200):
        large_gz_src.extend(hashlib.sha256(f"tls-gz-{blk}".encode()).digest())
    large_gz_src.extend(b"omega-tls-streaming-gzip-verified-tail-" * 3500)
    with open(os.path.join(root, "large_gzip.txt"), "wb") as f:
        f.write(bytes(large_gz_src))
    with open(conf, "w") as f:
        f.write(
            f"""pid {out_dir}/nginx.pid;
error_log {out_dir}/nginx-err.log;
events {{ worker_connections 32; }}
http {{
    access_log off;
    types {{ text/plain txt; application/octet-stream bin; }}
    default_type text/plain;
    client_body_temp_path {out_dir}/tmp_body;
    proxy_temp_path {out_dir}/tmp_proxy;
    fastcgi_temp_path {out_dir}/tmp_fastcgi;
    uwsgi_temp_path {out_dir}/tmp_uwsgi;
    scgi_temp_path {out_dir}/tmp_scgi;
    server {{
        listen 127.0.0.1:{nginx_port} ssl http2;
        ssl_certificate {cert};
        ssl_certificate_key {key};
        ssl_protocols TLSv1.2 TLSv1.3;
        location /hello.txt {{
            gzip off;
            root {root};
        }}
        location /large.bin {{
            gzip off;
            root {root};
        }}
        location /compressed.txt {{
            gzip on;
            gzip_min_length 1;
            gzip_types text/plain;
            root {root};
        }}
        location /large_gzip.txt {{
            gzip on;
            gzip_min_length 1;
            gzip_types text/plain;
            root {root};
        }}
    }}
}}
"""
        )
    nginx = subprocess.Popen(
        ["nginx", "-e", os.path.join(out_dir, "nginx-err.log"), "-c", conf, "-g", "daemon off;"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    try:
        ready = False
        for _ in range(40):
            if nginx.poll() is not None:
                raise RuntimeError(f"nginx exited early: {nginx.stderr.read().decode(errors='replace')}")
            try:
                probe = socket.create_connection(("127.0.0.1", nginx_port), timeout=0.1)
                probe.close()
                ready = True
                break
            except OSError:
                time.sleep(0.05)
        if not ready:
            raise RuntimeError("nginx did not listen in time")

        for name, extra_curl, paths in [
            ("nginx_h1_tls13", ["--http1.1", "--tlsv1.3", "--tls-max", "1.3"], ["/hello.txt"]),
            ("nginx_h2_tls13", ["--http2", "--tlsv1.3", "--tls-max", "1.3"], ["/hello.txt"]),
            ("nginx_h1_tls12", ["--http1.1", "--tlsv1.2", "--tls-max", "1.2"], ["/hello.txt"]),
            (
                "nginx_h1_tls13_obj",
                ["--http1.1", "--tlsv1.3", "--tls-max", "1.3", "-H", "Accept-Encoding: gzip"],
                ["/hello.txt", "/compressed.txt"],
            ),
            (
                "nginx_h1_tls12_obj",
                ["--http1.1", "--tlsv1.2", "--tls-max", "1.2", "-H", "Accept-Encoding: gzip"],
                ["/hello.txt", "/compressed.txt"],
            ),
            (
                "nginx_h2_tls13_obj",
                ["--http2", "--tlsv1.3", "--tls-max", "1.3", "-H", "Accept-Encoding: gzip"],
                ["/hello.txt", "/compressed.txt"],
            ),
            (
                "nginx_h1_tls13_large",
                ["--http1.1", "--tlsv1.3", "--tls-max", "1.3", "-H", "Accept-Encoding: gzip"],
                ["/large.bin", "/large_gzip.txt"],
            ),
            (
                "nginx_h2_tls13_large",
                ["--http2", "--tlsv1.3", "--tls-max", "1.3", "-H", "Accept-Encoding: gzip"],
                ["/large.bin", "/large_gzip.txt"],
            ),
        ]:
            keylog = os.path.join(out_dir, f"{name}.keys")
            pcap = os.path.join(out_dir, f"{name}.pcap")

            def run_curl(proxy_port, kl=keylog, args=extra_curl, url_paths=paths):
                env = os.environ.copy()
                env["SSLKEYLOGFILE"] = kl
                urls = [f"https://127.0.0.1:{proxy_port}{p}" for p in url_paths]
                subprocess.run(
                    [
                        "curl",
                        "-sS",
                        "-k",
                        "--no-sessionid",
                        "--noproxy",
                        "*",
                    ]
                    + args
                    + urls,
                    env=env,
                    stdout=subprocess.DEVNULL,
                    check=True,
                    timeout=15,
                )

            record_proxied_connection(nginx_port, pcap, run_curl)
    finally:
        nginx.terminate()
        nginx.wait(timeout=5)


def tamper_tls_app_data(src_pcap: str, dst_pcap: str, from_end: bool = False):
    """Flip one ciphertext byte inside a TLS ApplicationData record (0x17 0x03 0x03)
    and recompute its TCP checksum so TCP reassembly succeeds and AEAD auth must fail."""
    data = bytearray(open(src_pcap, "rb").read())
    off = 24
    candidates = []
    while off + 16 <= len(data):
        _, _, incl_len, _ = struct.unpack_from("<IIII", data, off)
        pkt_start = off + 16
        pkt_end = pkt_start + incl_len
        if pkt_end > len(data):
            break
        # Ethernet(14) + IPv4(20) + TCP(20) = 54
        if incl_len > 54 + 22:
            payload = data[pkt_start + 54 : pkt_end]
            idx = payload.find(b"\x17\x03\x03")
            if idx != -1 and idx + 12 < len(payload):
                candidates.append((pkt_start, pkt_end, idx))
        off = pkt_end
    if not candidates:
        raise RuntimeError("No TLS ApplicationData record found to tamper")
    pkt_start, pkt_end, idx = candidates[-1] if from_end else candidates[0]
    data[pkt_start + 54 + idx + 10] ^= 0x01
    src_ip = bytes(data[pkt_start + 26 : pkt_start + 30])
    dst_ip = bytes(data[pkt_start + 30 : pkt_start + 34])
    tcp_seg = bytearray(data[pkt_start + 34 : pkt_end])
    tcp_seg[16] = 0
    tcp_seg[17] = 0
    pseudo = src_ip + dst_ip + struct.pack("!BBH", 0, 6, len(tcp_seg))
    csum = checksum16(pseudo + bytes(tcp_seg))
    struct.pack_into("!H", data, pkt_start + 34 + 16, csum)
    with open(dst_pcap, "wb") as handle:
        handle.write(data)


def make_udp_frame(src_ip, dst_ip, src_port, dst_port, payload=b""):
    eth = b"\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00"
    udp_len = 8 + len(payload)
    udp_hdr = struct.pack("!HHHH", src_port, dst_port, udp_len, 0)
    pseudo = (
        socket.inet_aton(src_ip)
        + socket.inet_aton(dst_ip)
        + struct.pack("!BBH", 0, 17, udp_len)
    )
    udp_csum = checksum16(pseudo + udp_hdr + payload)
    if udp_csum == 0:
        udp_csum = 0xFFFF
    udp_hdr = struct.pack("!HHHH", src_port, dst_port, udp_len, udp_csum)
    total_len = 20 + udp_len
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        1,
        0,
        64,
        17,
        0,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    ip_csum = checksum16(ip_hdr)
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        1,
        0,
        64,
        17,
        ip_csum,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    return eth + ip_hdr + udp_hdr + payload


def run_tls13_multi_resumption_case(out_dir, cert, key):
    """Capture TWO TLS 1.3 connections in one PCAP + one NSS keylog against a live
    OpenSSL 3 server: Connection 1 performs a full handshake and receives a
    NewSessionTicket; Connection 2 resumes via PSK with 0-RTT early data."""
    srv_port = free_port()
    keylog = os.path.join(out_dir, "tls13_multi_resume.keys")
    pcap = os.path.join(out_dir, "tls13_multi_resume.pcap")
    meta = os.path.join(out_dir, "tls13_multi_resume.meta")
    sess_file = os.path.join(out_dir, "tls13_sess.pem")
    early_file = os.path.join(out_dir, "tls13_early.txt")
    early_payload = b"GET /conn2-early HTTP/1.0\r\nHost: resume.test\r\n\r\n"
    with open(early_file, "wb") as f:
        f.write(early_payload)

    srv_cmd = [
        "openssl",
        "s_server",
        "-accept",
        f"127.0.0.1:{srv_port}",
        "-cert",
        cert,
        "-key",
        key,
        "-tls1_3",
        "-ciphersuites",
        "TLS_AES_128_GCM_SHA256",
        "-keylogfile",
        keylog,
        "-early_data",
        "-max_early_data",
        "16384",
        "-naccept",
        "2",
    ]
    srv = subprocess.Popen(srv_cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    time.sleep(0.3)

    all_frames = []

    def proxy_one(client_port, client_fn):
        proxy = socket.socket()
        proxy.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        proxy.bind(("127.0.0.1", 0))
        proxy_port = proxy.getsockname()[1]
        proxy.listen(1)

        frames = []
        c_ip, s_ip = "10.0.0.1", "10.0.0.2"
        s_port = 443
        c_seq, s_seq = 1000, 2000
        lock = threading.Lock()
        frames.append(make_tcp_frame(c_ip, s_ip, client_port, s_port, c_seq, 0, 0x02))
        c_seq += 1
        frames.append(make_tcp_frame(s_ip, c_ip, s_port, client_port, s_seq, c_seq, 0x12))
        s_seq += 1
        frames.append(make_tcp_frame(c_ip, s_ip, client_port, s_port, c_seq, s_seq, 0x10))

        def worker():
            nonlocal c_seq, s_seq
            cli_conn, _ = proxy.accept()
            srv_conn = socket.create_connection(("127.0.0.1", srv_port))

            def pump(src, dst, from_client):
                nonlocal c_seq, s_seq
                try:
                    while True:
                        chunk = src.recv(4096)
                        if not chunk:
                            break
                        with lock:
                            for off in range(0, len(chunk), 1400):
                                seg = chunk[off : off + 1400]
                                if from_client:
                                    frames.append(
                                        make_tcp_frame(
                                            c_ip, s_ip, client_port, s_port, c_seq, s_seq, 0x18, seg
                                        )
                                    )
                                    c_seq += len(seg)
                                else:
                                    frames.append(
                                        make_tcp_frame(
                                            s_ip, c_ip, s_port, client_port, s_seq, c_seq, 0x18, seg
                                        )
                                    )
                                    s_seq += len(seg)
                        dst.sendall(chunk)
                finally:
                    try:
                        dst.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass

            t1 = threading.Thread(target=pump, args=(cli_conn, srv_conn, True))
            t2 = threading.Thread(target=pump, args=(srv_conn, cli_conn, False))
            t1.start()
            t2.start()
            t1.join()
            t2.join()
            frames.append(make_tcp_frame(c_ip, s_ip, client_port, s_port, c_seq, s_seq, 0x11))
            c_seq += 1
            frames.append(make_tcp_frame(s_ip, c_ip, s_port, client_port, s_seq, c_seq, 0x11))
            s_seq += 1
            frames.append(make_tcp_frame(c_ip, s_ip, client_port, s_port, c_seq, s_seq, 0x10))
            cli_conn.close()
            srv_conn.close()
            proxy.close()

        t = threading.Thread(target=worker)
        t.start()
        client_fn(proxy_port)
        t.join(timeout=10)
        return frames

    try:
        def client1(proxy_port):
            cli = subprocess.Popen(
                [
                    "openssl",
                    "s_client",
                    "-connect",
                    f"127.0.0.1:{proxy_port}",
                    "-tls1_3",
                    "-ciphersuites",
                    "TLS_AES_128_GCM_SHA256",
                    "-sess_out",
                    sess_file,
                ],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
            )
            time.sleep(0.25)
            cli.stdin.write(b"CONN1-FULL-HANDSHAKE\n")
            cli.stdin.flush()
            srv.stdin.write(b"SRV-REPLY-CONN1\n")
            srv.stdin.flush()
            time.sleep(0.2)
            cli.stdin.write(b"Q\n")
            cli.stdin.flush()
            cli.communicate(timeout=10)

        def client2(proxy_port):
            cli = subprocess.Popen(
                [
                    "openssl",
                    "s_client",
                    "-connect",
                    f"127.0.0.1:{proxy_port}",
                    "-tls1_3",
                    "-ciphersuites",
                    "TLS_AES_128_GCM_SHA256",
                    "-sess_in",
                    sess_file,
                    "-early_data",
                    early_file,
                ],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
            )
            time.sleep(0.25)
            cli.stdin.write(b"CONN2-1RTT-AFTER-EARLY\n")
            cli.stdin.flush()
            srv.stdin.write(b"SRV-REPLY-CONN2-RESUMED\n")
            srv.stdin.flush()
            time.sleep(0.2)
            cli.stdin.write(b"Q\n")
            cli.stdin.flush()
            cli.communicate(timeout=10)

        f1 = proxy_one(51100, client1)
        conn2_first = len(f1) + 1
        f2 = proxy_one(51101, client2)
        all_frames = f1 + f2
        write_pcap(pcap, all_frames)
        with open(meta, "w") as mf:
            mf.write(f"{conn2_first}\n")
        tamper_tls_app_data(pcap, os.path.join(out_dir, "tampered_tls13_resume.pcap"), from_end=True)
    finally:
        srv.terminate()
        try:
            srv.wait(timeout=5)
        except subprocess.TimeoutExpired:
            srv.kill()


def run_dtls12_openssl_case(out_dir, cert, key, name, cipher_arg, msg_line, srv_reply):
    """Capture a live local-loopback OpenSSL 3 DTLS 1.2 session over UDP."""
    usock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    usock.bind(("127.0.0.1", 0))
    srv_port = usock.getsockname()[1]
    usock.close()

    keylog = os.path.join(out_dir, f"{name}.keys")
    pcap = os.path.join(out_dir, f"{name}.pcap")
    srv_cmd = [
        "openssl",
        "s_server",
        "-dtls1_2",
        "-accept",
        f"127.0.0.1:{srv_port}",
        "-cert",
        cert,
        "-key",
        key,
        "-keylogfile",
        keylog,
        "-cipher",
        cipher_arg,
        "-naccept",
        "1",
    ]
    srv = subprocess.Popen(srv_cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    time.sleep(0.3)

    proxy_cli = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    proxy_cli.bind(("127.0.0.1", 0))
    proxy_port = proxy_cli.getsockname()[1]
    proxy_srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    proxy_srv.bind(("127.0.0.1", 0))
    proxy_cli.settimeout(0.2)
    proxy_srv.settimeout(0.2)

    frames = []
    c_ip, s_ip = "10.0.1.1", "10.0.1.2"
    c_port, s_port = 52000, 4433
    stop_evt = threading.Event()
    cli_addr = [None]

    def udp_proxy():
        import select
        while not stop_evt.is_set():
            r, _, _ = select.select([proxy_cli, proxy_srv], [], [], 0.1)
            for s in r:
                data, addr = s.recvfrom(65535)
                if s is proxy_cli:
                    cli_addr[0] = addr
                    frames.append(make_udp_frame(c_ip, s_ip, c_port, s_port, data))
                    proxy_srv.sendto(data, ("127.0.0.1", srv_port))
                else:
                    frames.append(make_udp_frame(s_ip, c_ip, s_port, c_port, data))
                    if cli_addr[0] is not None:
                        proxy_cli.sendto(data, cli_addr[0])

    t = threading.Thread(target=udp_proxy)
    t.start()
    try:
        cli = subprocess.Popen(
            [
                "openssl",
                "s_client",
                "-dtls1_2",
                "-connect",
                f"127.0.0.1:{proxy_port}",
                "-cipher",
                cipher_arg,
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
        time.sleep(0.25)
        cli.stdin.write(msg_line.encode() + b"\n")
        cli.stdin.flush()
        srv.stdin.write(srv_reply.encode() + b"\n")
        srv.stdin.flush()
        time.sleep(0.2)
        cli.stdin.write(b"Q\n")
        cli.stdin.flush()
        cli.communicate(timeout=10)
        time.sleep(0.15)
    finally:
        stop_evt.set()
        t.join(timeout=5)
        proxy_cli.close()
        proxy_srv.close()
        srv.terminate()
        try:
            srv.wait(timeout=5)
        except subprocess.TimeoutExpired:
            srv.kill()

    write_pcap(pcap, frames)


def tamper_udp_dtls(src_pcap: str, dst_pcap: str, unified: bool = False):
    """Flip one ciphertext byte in the last encrypted DTLS UDP record and recompute UDP checksum."""
    data = bytearray(open(src_pcap, "rb").read())
    off = 24
    candidates = []
    while off + 16 <= len(data):
        _, _, incl_len, _ = struct.unpack_from("<IIII", data, off)
        pkt_start = off + 16
        pkt_end = pkt_start + incl_len
        if pkt_end > len(data):
            break
        # Ethernet(14) + IPv4(20) + UDP(8) = 42
        if incl_len > 42 + 20:
            payload = data[pkt_start + 42 : pkt_end]
            if unified:
                if (payload[0] & 0xE0) == 0x20:
                    candidates.append((pkt_start, pkt_end))
            else:
                if payload[0] == 23 and struct.unpack_from("!H", payload, 3)[0] >= 1:
                    candidates.append((pkt_start, pkt_end))
        off = pkt_end
    if not candidates:
        raise RuntimeError("No encrypted DTLS record found to tamper")
    pkt_start, pkt_end = candidates[-1]
    data[pkt_end - 2] ^= 0x01
    src_ip = bytes(data[pkt_start + 26 : pkt_start + 30])
    dst_ip = bytes(data[pkt_start + 30 : pkt_start + 34])
    udp_seg = bytearray(data[pkt_start + 34 : pkt_end])
    udp_seg[6] = 0
    udp_seg[7] = 0
    pseudo = src_ip + dst_ip + struct.pack("!BBH", 0, 17, len(udp_seg))
    csum = checksum16(pseudo + bytes(udp_seg))
    if csum == 0:
        csum = 0xFFFF
    struct.pack_into("!H", data, pkt_start + 34 + 6, csum)
    with open(dst_pcap, "wb") as handle:
        handle.write(data)


def generate_dtls13_case(out_dir, name, suite_id):
    """Build a genuine RFC 9147 DTLS 1.3 PCAP + NSS keylog with Epoch 1 Early Data,
    Epoch 2 Handshake, Epoch 3 App Data (2B SN + 1B SN without L), and Epoch 4
    post-KeyUpdate ratcheted App Data, independently verifiable by TShark 4.2.2."""
    import hashlib
    import hmac as hmac_mod
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

    def expand_label(secret, label, length):
        full_label = b"dtls13" + label
        info = struct.pack("!HB", length, len(full_label)) + full_label + b"\x00" + b"\x01"
        return hmac_mod.new(secret, info, hashlib.sha256).digest()[:length]

    def derive_epoch(secret):
        klen = 16 if suite_id == 0x1301 else 32
        return (
            expand_label(secret, b"key", klen),
            expand_label(secret, b"iv", 12),
            expand_label(secret, b"sn", klen),
        )

    def sn_mask(sn_key, sample):
        if suite_id == 0x1301:
            enc = Cipher(algorithms.AES(sn_key), modes.ECB()).encryptor()
            return enc.update(sample) + enc.finalize()
        else:
            # RFC 9147 §4.2.3 / RFC 9001 §5.4.4 ChaCha20 mask: sample[0..4] counter + sample[4..16] nonce
            enc = Cipher(algorithms.ChaCha20(sn_key, sample), mode=None).encryptor()
            return enc.update(b"\x00" * 5)

    def seal_unified(secret, epoch_bits, seq48, inner_ct, inner_pt, sn_len=1, with_len=True):
        key, iv, sn_key = derive_epoch(secret)
        b0 = 0x20 | (0x08 if sn_len == 2 else 0x00) | (0x04 if with_len else 0x00) | (epoch_bits & 0x03)
        raw_sn = struct.pack("!H", seq48 & 0xFFFF) if sn_len == 2 else struct.pack("!B", seq48 & 0xFF)
        plaintext = inner_pt + bytes([inner_ct])
        ct_len = len(plaintext) + 16
        hdr_unmasked = bytes([b0]) + raw_sn + (struct.pack("!H", ct_len) if with_len else b"")
        nonce = bytes(a ^ b for a, b in zip(iv, struct.pack("!IQ", 0, seq48)))
        aead = AESGCM(key) if suite_id == 0x1301 else ChaCha20Poly1305(key)
        ct = aead.encrypt(nonce, plaintext, hdr_unmasked)
        mask = sn_mask(sn_key, ct[:16])
        masked_sn = bytes(a ^ b for a, b in zip(raw_sn, mask[:sn_len]))
        return bytes([b0]) + masked_sn + (struct.pack("!H", ct_len) if with_len else b"") + ct

    cr = hashlib.sha256(f"{name}-client-random".encode()).digest()
    sr = hashlib.sha256(f"{name}-server-random".encode()).digest()
    c_early_sec = hashlib.sha256(f"{name}-c-early".encode()).digest()
    c_hs_sec = hashlib.sha256(f"{name}-c-hs".encode()).digest()
    s_hs_sec = hashlib.sha256(f"{name}-s-hs".encode()).digest()
    c_app0_sec = hashlib.sha256(f"{name}-c-app0".encode()).digest()
    s_app0_sec = hashlib.sha256(f"{name}-s-app0".encode()).digest()
    c_app1_sec = expand_label(c_app0_sec, b"traffic upd", 32)

    # Cleartext DTLSPlaintext ClientHello (epoch 0)
    ch_exts = struct.pack("!HHB", 0x002B, 3, 2) + struct.pack("!H", 0xFEFC)
    ch_body = (
        struct.pack("!H", 0xFEFD)
        + cr
        + b"\x00"  # session_id_len = 0
        + b"\x00"  # cookie_len = 0
        + struct.pack("!HH", 2, suite_id)
        + b"\x01\x00"  # compression
        + struct.pack("!H", len(ch_exts))
        + ch_exts
    )
    ch_hs = (
        b"\x01"
        + len(ch_body).to_bytes(3, "big")
        + struct.pack("!H", 0)
        + (0).to_bytes(3, "big")
        + len(ch_body).to_bytes(3, "big")
        + ch_body
    )
    ch_rec = struct.pack("!BHH", 22, 0xFEFD, 0) + (0).to_bytes(6, "big") + struct.pack("!H", len(ch_hs)) + ch_hs

    # Cleartext DTLSPlaintext ServerHello (epoch 0, supported_versions = 0xfefc, pre_shared_key = 0)
    sh_exts = struct.pack("!HHH", 0x002B, 2, 0xFEFC) + struct.pack("!HHH", 0x0029, 2, 0)
    sh_body = (
        struct.pack("!H", 0xFEFD)
        + sr
        + b"\x00"  # session_id_len = 0
        + struct.pack("!HB", suite_id, 0)
        + struct.pack("!H", len(sh_exts))
        + sh_exts
    )
    sh_hs = (
        b"\x02"
        + len(sh_body).to_bytes(3, "big")
        + struct.pack("!H", 0)
        + (0).to_bytes(3, "big")
        + len(sh_body).to_bytes(3, "big")
        + sh_body
    )
    sh_rec = struct.pack("!BHH", 22, 0xFEFD, 0) + (0).to_bytes(6, "big") + struct.pack("!H", len(sh_hs)) + sh_hs

    # Encrypted DTLSCiphertext Unified Header records
    rec_early = seal_unified(c_early_sec, 1, 0, 23, b"DTLS13-EARLY-0RTT\n", sn_len=1, with_len=True)
    # Minimal EncryptedExtensions (empty) in Epoch 2 Handshake
    ee_hs = b"\x08\x00\x00\x02\x00\x01\x00\x00\x00\x00\x00\x02\x00\x00"
    rec_shs = seal_unified(s_hs_sec, 2, 0, 22, ee_hs, sn_len=1, with_len=True)
    rec_capp0 = seal_unified(c_app0_sec, 3, 0, 23, b"DTLS13-CLIENT-APP-GEN0\n", sn_len=2, with_len=True)
    rec_sapp0 = seal_unified(s_app0_sec, 3, 0, 23, b"DTLS13-SERVER-APP-GEN0\n", sn_len=1, with_len=False)
    # Epoch 4 (4 % 4 == 0) post-KeyUpdate ratcheted client ApplicationData!
    rec_capp1 = seal_unified(c_app1_sec, 0, 0, 23, b"DTLS13-CLIENT-APP-EPOCH4\n", sn_len=1, with_len=True)

    c_ip, s_ip = "10.0.2.1", "10.0.2.2"
    c_port, s_port = 53000, 4433
    frames = [
        make_udp_frame(c_ip, s_ip, c_port, s_port, ch_rec),
        make_udp_frame(s_ip, c_ip, s_port, c_port, sh_rec),
        make_udp_frame(c_ip, s_ip, c_port, s_port, rec_early),
        make_udp_frame(s_ip, c_ip, s_port, c_port, rec_shs),
        make_udp_frame(c_ip, s_ip, c_port, s_port, rec_capp0),
        make_udp_frame(s_ip, c_ip, s_port, c_port, rec_sapp0),
        make_udp_frame(c_ip, s_ip, c_port, s_port, rec_capp1),
    ]
    pcap = os.path.join(out_dir, f"{name}.pcap")
    keylog = os.path.join(out_dir, f"{name}.keys")
    write_pcap(pcap, frames)
    with open(keylog, "w") as kf:
        cr_hex = cr.hex()
        kf.write(f"CLIENT_EARLY_TRAFFIC_SECRET {cr_hex} {c_early_sec.hex()}\n")
        kf.write(f"CLIENT_HANDSHAKE_TRAFFIC_SECRET {cr_hex} {c_hs_sec.hex()}\n")
        kf.write(f"SERVER_HANDSHAKE_TRAFFIC_SECRET {cr_hex} {s_hs_sec.hex()}\n")
        kf.write(f"CLIENT_TRAFFIC_SECRET_0 {cr_hex} {c_app0_sec.hex()}\n")
        kf.write(f"SERVER_TRAFFIC_SECRET_0 {cr_hex} {s_app0_sec.hex()}\n")


def main():
    out_dir = os.path.abspath(sys.argv[1])
    cert = os.path.join(out_dir, "cert.pem")
    key = os.path.join(out_dir, "key.pem")
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            key,
            "-out",
            cert,
            "-days",
            "1",
            "-nodes",
            "-subj",
            "/CN=127.0.0.1",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=True,
    )

    suites = [
        ("tls13_aes128", ["-tls1_3", "-ciphersuites", "TLS_AES_128_GCM_SHA256"], "GET /aes128 HTTP/1.0\r\nHost: example.test\r\n\r\n"),
        ("tls13_aes256", ["-tls1_3", "-ciphersuites", "TLS_AES_256_GCM_SHA384"], "GET /aes256 HTTP/1.0\r\nHost: example.test\r\n\r\n"),
        ("tls13_chacha", ["-tls1_3", "-ciphersuites", "TLS_CHACHA20_POLY1305_SHA256"], "GET /chacha HTTP/1.0\r\nHost: example.test\r\n\r\n"),
        ("tls12_aes128", ["-tls1_2", "-cipher", "ECDHE-RSA-AES128-GCM-SHA256"], "GET /tls12a HTTP/1.0\r\nHost: example.test\r\n\r\n"),
        ("tls12_aes256", ["-tls1_2", "-cipher", "ECDHE-RSA-AES256-GCM-SHA384"], "GET /tls12b HTTP/1.0\r\nHost: example.test\r\n\r\n"),
        ("tls12_chacha", ["-tls1_2", "-cipher", "ECDHE-RSA-CHACHA20-POLY1305"], "GET /tls12c HTTP/1.0\r\nHost: example.test\r\n\r\n"),
    ]
    for name, args, req in suites:
        run_openssl_case(out_dir, cert, key, name, args, args, req)

    run_nginx_cases(out_dir, cert, key)
    tamper_tls_app_data(
        os.path.join(out_dir, "nginx_h1_tls13.pcap"),
        os.path.join(out_dir, "tampered_tls13.pcap"),
    )
    tamper_tls_app_data(
        os.path.join(out_dir, "nginx_h1_tls12.pcap"),
        os.path.join(out_dir, "tampered_tls12.pcap"),
    )
    tamper_tls_app_data(
        os.path.join(out_dir, "nginx_h1_tls13_large.pcap"),
        os.path.join(out_dir, "tampered_tls13_large.pcap"),
        from_end=True,
    )

    # Multi-connection TLS 1.3 PSK resumption + 0-RTT early data (live OpenSSL 3)
    run_tls13_multi_resumption_case(out_dir, cert, key)

    # Live OpenSSL 3 DTLS 1.2 (3 AEAD suites + 1-bit tamper)
    for name, cipher_arg, msg, reply in [
        ("dtls12_aes128", "ECDHE-RSA-AES128-GCM-SHA256", "DTLS12-AES128-HELLO", "SRV-DTLS12-AES128-OK"),
        ("dtls12_aes256", "ECDHE-RSA-AES256-GCM-SHA384", "DTLS12-AES256-HELLO", "SRV-DTLS12-AES256-OK"),
        ("dtls12_chacha", "ECDHE-RSA-CHACHA20-POLY1305", "DTLS12-CHACHA-HELLO", "SRV-DTLS12-CHACHA-OK"),
    ]:
        run_dtls12_openssl_case(out_dir, cert, key, name, cipher_arg, msg, reply)
    tamper_udp_dtls(
        os.path.join(out_dir, "dtls12_aes128.pcap"),
        os.path.join(out_dir, "tampered_dtls12.pcap"),
        unified=False,
    )

    # RFC 9147 DTLS 1.3 (AES-128-GCM + ChaCha20-Poly1305, Epoch 1/2/3/4 + 1-bit tamper)
    generate_dtls13_case(out_dir, "dtls13_aes128", 0x1301)
    generate_dtls13_case(out_dir, "dtls13_chacha", 0x1303)
    tamper_udp_dtls(
        os.path.join(out_dir, "dtls13_aes128.pcap"),
        os.path.join(out_dir, "tampered_dtls13.pcap"),
        unified=True,
    )

    # RFC 9146 DTLS 1.2 Connection IDs (tls12_cid=25) with bidirectional CIDs + NAT IP/port migration
    generate_dtls12_cid_case(out_dir, "dtls12_cid_aes128", 0xC02F)
    generate_dtls12_cid_case(out_dir, "dtls12_cid_chacha", 0xCCA8)
    tamper_udp_dtls_cid(
        os.path.join(out_dir, "dtls12_cid_aes128.pcap"),
        os.path.join(out_dir, "tampered_dtls12_cid_hdr.pcap"),
        dtls13=False,
        tamper_cid=True,
    )
    tamper_udp_dtls_cid(
        os.path.join(out_dir, "dtls12_cid_aes128.pcap"),
        os.path.join(out_dir, "tampered_dtls12_cid_ct.pcap"),
        dtls13=False,
        tamper_cid=False,
    )

    # RFC 9147 DTLS 1.3 Connection IDs (C=1 unified headers + EncryptedExtensions ext 54 + NAT migration + KeyUpdate)
    generate_dtls13_cid_case(out_dir, "dtls13_cid_aes128", 0x1301)
    generate_dtls13_cid_case(out_dir, "dtls13_cid_chacha", 0x1303)
    tamper_udp_dtls_cid(
        os.path.join(out_dir, "dtls13_cid_aes128.pcap"),
        os.path.join(out_dir, "tampered_dtls13_cid_hdr.pcap"),
        dtls13=True,
        tamper_cid=True,
    )
    tamper_udp_dtls_cid(
        os.path.join(out_dir, "dtls13_cid_aes128.pcap"),
        os.path.join(out_dir, "tampered_dtls13_cid_ct.pcap"),
        dtls13=True,
        tamper_cid=False,
    )


def generate_dtls12_cid_case(out_dir, name, suite_id):
    """Build a genuine RFC 9146 DTLS 1.2 Connection ID (content_type 25) PCAP + NSS keylog
    with bidirectional 8-byte CIDs (ext 54 in ClientHello and ServerHello), DTLSInnerPlaintext
    padding, and client UDP IP+port NAT migration mid-session."""
    import hashlib
    import hmac as hmac_mod
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

    def prf_sha256(secret, label, seed, length):
        full_seed = label + seed
        a = hmac_mod.new(secret, full_seed, hashlib.sha256).digest()
        out = bytearray()
        while len(out) < length:
            out.extend(hmac_mod.new(secret, a + full_seed, hashlib.sha256).digest())
            a = hmac_mod.new(secret, a, hashlib.sha256).digest()
        return bytes(out[:length])

    cr = hashlib.sha256(f"{name}-client-random".encode()).digest()
    sr = hashlib.sha256(f"{name}-server-random".encode()).digest()
    ms = hashlib.sha384(f"{name}-master-secret".encode()).digest()
    client_rx_cid = bytes.fromhex("c1c2c3c4c5c6c7c8")
    server_rx_cid = bytes.fromhex("5152535455565758")

    is_gcm = suite_id == 0xC02F
    klen = 16 if is_gcm else 32
    ivlen = 4 if is_gcm else 12
    kb = prf_sha256(ms, b"key expansion", sr + cr, 2 * (klen + ivlen))
    c_key = kb[0:klen]
    s_key = kb[klen : 2 * klen]
    c_iv = kb[2 * klen : 2 * klen + ivlen]
    s_iv = kb[2 * klen + ivlen : 2 * klen + 2 * ivlen]

    def seal_cid12(from_client, epoch, seq48, inner_ct, payload, pad_zeros=0):
        cid = server_rx_cid if from_client else client_rx_cid
        key = c_key if from_client else s_key
        iv = c_iv if from_client else s_iv
        inner_pt = payload + bytes([inner_ct]) + (b"\x00" * pad_zeros)
        aad = (
            (b"\xff" * 8)
            + bytes([25, len(cid), 25])
            + struct.pack("!HH", 0xFEFD, epoch)
            + seq48.to_bytes(6, "big")
            + cid
            + struct.pack("!H", len(inner_pt))
        )
        epoch_seq_bytes = struct.pack("!H", epoch) + seq48.to_bytes(6, "big")
        if is_gcm:
            exp_iv = epoch_seq_bytes
            nonce = iv + exp_iv
            ct = AESGCM(key).encrypt(nonce, inner_pt, aad)
            frag = exp_iv + ct
        else:
            seq64 = (epoch << 48) | seq48
            nonce = bytes(a ^ b for a, b in zip(iv, struct.pack("!IQ", 0, seq64)))
            frag = ChaCha20Poly1305(key).encrypt(nonce, inner_pt, aad)
        return (
            struct.pack("!BHH", 25, 0xFEFD, epoch)
            + seq48.to_bytes(6, "big")
            + cid
            + struct.pack("!H", len(frag))
            + frag
        )

    # Cleartext ClientHello with connection_id(54) = client_rx_cid
    ch_exts = struct.pack("!HHB", 0x0036, 1 + len(client_rx_cid), len(client_rx_cid)) + client_rx_cid
    ch_body = (
        struct.pack("!H", 0xFEFD)
        + cr
        + b"\x00\x00"
        + struct.pack("!HH", 2, suite_id)
        + b"\x01\x00"
        + struct.pack("!H", len(ch_exts))
        + ch_exts
    )
    ch_hs = (
        b"\x01"
        + len(ch_body).to_bytes(3, "big")
        + struct.pack("!H", 0)
        + (0).to_bytes(3, "big")
        + len(ch_body).to_bytes(3, "big")
        + ch_body
    )
    ch_rec = struct.pack("!BHH", 22, 0xFEFD, 0) + (0).to_bytes(6, "big") + struct.pack("!H", len(ch_hs)) + ch_hs

    # Cleartext ServerHello with connection_id(54) = server_rx_cid
    sh_exts = struct.pack("!HHB", 0x0036, 1 + len(server_rx_cid), len(server_rx_cid)) + server_rx_cid
    sh_body = (
        struct.pack("!H", 0xFEFD)
        + sr
        + b"\x00"
        + struct.pack("!HB", suite_id, 0)
        + struct.pack("!H", len(sh_exts))
        + sh_exts
    )
    sh_hs = (
        b"\x02"
        + len(sh_body).to_bytes(3, "big")
        + struct.pack("!H", 0)
        + (0).to_bytes(3, "big")
        + len(sh_body).to_bytes(3, "big")
        + sh_body
    )
    sh_rec = struct.pack("!BHH", 22, 0xFEFD, 0) + (0).to_bytes(6, "big") + struct.pack("!H", len(sh_hs)) + sh_hs

    c_ccs = struct.pack("!BHH", 20, 0xFEFD, 0) + (1).to_bytes(6, "big") + struct.pack("!HB", 1, 1)
    s_ccs = struct.pack("!BHH", 20, 0xFEFD, 0) + (1).to_bytes(6, "big") + struct.pack("!HB", 1, 1)

    c_rec0 = seal_cid12(True, 1, 0, 23, b"DTLS12-CID-PRE-MIGRATION\n", pad_zeros=3)
    s_rec0 = seal_cid12(False, 1, 0, 23, b"SRV-DTLS12-CID-PRE-MIGRATION\n", pad_zeros=1)
    c_rec1 = seal_cid12(True, 1, 1, 23, b"DTLS12-CID-POST-NAT-MIGRATION\n", pad_zeros=0)
    s_rec1 = seal_cid12(False, 1, 1, 23, b"SRV-DTLS12-CID-POST-NAT-MIGRATION\n", pad_zeros=2)

    c_ip, c_port = "10.0.3.1", 54000
    mig_ip, mig_port = "10.0.9.99", 59999
    s_ip, s_port = "10.0.3.2", 4433
    frames = [
        make_udp_frame(c_ip, s_ip, c_port, s_port, ch_rec),
        make_udp_frame(s_ip, c_ip, s_port, c_port, sh_rec),
        make_udp_frame(c_ip, s_ip, c_port, s_port, c_ccs),
        make_udp_frame(s_ip, c_ip, s_port, c_port, s_ccs),
        make_udp_frame(c_ip, s_ip, c_port, s_port, c_rec0),
        make_udp_frame(s_ip, c_ip, s_port, c_port, s_rec0),
        make_udp_frame(mig_ip, s_ip, mig_port, s_port, c_rec1),
        make_udp_frame(s_ip, mig_ip, s_port, mig_port, s_rec1),
    ]
    write_pcap(os.path.join(out_dir, f"{name}.pcap"), frames)
    with open(os.path.join(out_dir, f"{name}.keys"), "w") as kf:
        kf.write(f"CLIENT_RANDOM {cr.hex()} {ms.hex()}\n")


def generate_dtls13_cid_case(out_dir, name, suite_id):
    """Build a genuine RFC 9147 DTLS 1.3 Connection ID (C=1 unified headers) PCAP + NSS keylog
    with ClientHello ext 54, decrypted Epoch 2 EncryptedExtensions ext 54, NAT IP/port migration,
    1B/2B encrypted sequence numbers, L=0/L=1, and Epoch 4 KeyUpdate."""
    import hashlib
    import hmac as hmac_mod
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

    def expand_label(secret, label, length):
        full_label = b"dtls13" + label
        info = struct.pack("!HB", length, len(full_label)) + full_label + b"\x00" + b"\x01"
        return hmac_mod.new(secret, info, hashlib.sha256).digest()[:length]

    def derive_epoch(secret):
        klen = 16 if suite_id == 0x1301 else 32
        return (
            expand_label(secret, b"key", klen),
            expand_label(secret, b"iv", 12),
            expand_label(secret, b"sn", klen),
        )

    def sn_mask(sn_key, sample):
        if suite_id == 0x1301:
            enc = Cipher(algorithms.AES(sn_key), modes.ECB()).encryptor()
            return enc.update(sample) + enc.finalize()
        enc = Cipher(algorithms.ChaCha20(sn_key, sample), mode=None).encryptor()
        return enc.update(b"\x00" * 5)

    def seal_unified_cid(secret, epoch_bits, seq48, inner_ct, inner_pt, cid, sn_len=1, with_len=True, pad_zeros=0):
        key, iv, sn_key = derive_epoch(secret)
        b0 = (
            0x20
            | (0x10 if len(cid) > 0 else 0x00)
            | (0x08 if sn_len == 2 else 0x00)
            | (0x04 if with_len else 0x00)
            | (epoch_bits & 0x03)
        )
        raw_sn = struct.pack("!H", seq48 & 0xFFFF) if sn_len == 2 else struct.pack("!B", seq48 & 0xFF)
        plaintext = inner_pt + bytes([inner_ct]) + (b"\x00" * pad_zeros)
        ct_len = len(plaintext) + 16
        hdr_unmasked = bytes([b0]) + cid + raw_sn + (struct.pack("!H", ct_len) if with_len else b"")
        nonce = bytes(a ^ b for a, b in zip(iv, struct.pack("!IQ", 0, seq48)))
        aead = AESGCM(key) if suite_id == 0x1301 else ChaCha20Poly1305(key)
        ct = aead.encrypt(nonce, plaintext, hdr_unmasked)
        mask = sn_mask(sn_key, ct[:16])
        masked_sn = bytes(a ^ b for a, b in zip(raw_sn, mask[:sn_len]))
        return bytes([b0]) + cid + masked_sn + (struct.pack("!H", ct_len) if with_len else b"") + ct

    cr = hashlib.sha256(f"{name}-client-random".encode()).digest()
    sr = hashlib.sha256(f"{name}-server-random".encode()).digest()
    c_hs_sec = hashlib.sha256(f"{name}-c-hs".encode()).digest()
    s_hs_sec = hashlib.sha256(f"{name}-s-hs".encode()).digest()
    c_app0_sec = hashlib.sha256(f"{name}-c-app0".encode()).digest()
    s_app0_sec = hashlib.sha256(f"{name}-s-app0".encode()).digest()
    c_app1_sec = expand_label(c_app0_sec, b"traffic upd", 32)
    client_rx_cid = bytes.fromhex("d1d2d3d4d5d6d7d8")
    server_rx_cid = bytes.fromhex("6162636465666768")

    # ClientHello with supported_versions(43)=0xfefc + connection_id(54)=client_rx_cid
    ch_exts = (
        struct.pack("!HHB", 0x002B, 3, 2)
        + struct.pack("!H", 0xFEFC)
        + struct.pack("!HHB", 0x0036, 1 + len(client_rx_cid), len(client_rx_cid))
        + client_rx_cid
    )
    ch_body = (
        struct.pack("!H", 0xFEFD)
        + cr
        + b"\x00\x00"
        + struct.pack("!HH", 2, suite_id)
        + b"\x01\x00"
        + struct.pack("!H", len(ch_exts))
        + ch_exts
    )
    ch_hs = (
        b"\x01"
        + len(ch_body).to_bytes(3, "big")
        + struct.pack("!H", 0)
        + (0).to_bytes(3, "big")
        + len(ch_body).to_bytes(3, "big")
        + ch_body
    )
    ch_rec = struct.pack("!BHH", 22, 0xFEFD, 0) + (0).to_bytes(6, "big") + struct.pack("!H", len(ch_hs)) + ch_hs

    # ServerHello with supported_versions(43)=0xfefc
    sh_exts = struct.pack("!HHH", 0x002B, 2, 0xFEFC)
    sh_body = (
        struct.pack("!H", 0xFEFD)
        + sr
        + b"\x00"
        + struct.pack("!HB", suite_id, 0)
        + struct.pack("!H", len(sh_exts))
        + sh_exts
    )
    sh_hs = (
        b"\x02"
        + len(sh_body).to_bytes(3, "big")
        + struct.pack("!H", 0)
        + (0).to_bytes(3, "big")
        + len(sh_body).to_bytes(3, "big")
        + sh_body
    )
    sh_rec = struct.pack("!BHH", 22, 0xFEFD, 0) + (0).to_bytes(6, "big") + struct.pack("!H", len(sh_hs)) + sh_hs

    # Epoch 2 EncryptedExtensions carrying connection_id(54)=server_rx_cid, sent under C=1 with client_rx_cid!
    ee_exts = struct.pack("!HHB", 0x0036, 1 + len(server_rx_cid), len(server_rx_cid)) + server_rx_cid
    ee_body = struct.pack("!H", len(ee_exts)) + ee_exts
    ee_hs = (
        b"\x08"
        + len(ee_body).to_bytes(3, "big")
        + struct.pack("!H", 1)
        + (0).to_bytes(3, "big")
        + len(ee_body).to_bytes(3, "big")
        + ee_body
    )
    rec_shs = seal_unified_cid(s_hs_sec, 2, 0, 22, ee_hs, client_rx_cid, sn_len=1, with_len=True)
    rec_capp0 = seal_unified_cid(c_app0_sec, 3, 0, 23, b"DTLS13-CID-PRE-MIGRATION\n", server_rx_cid, sn_len=2, with_len=True, pad_zeros=2)
    rec_sapp0 = seal_unified_cid(s_app0_sec, 3, 0, 23, b"SRV-DTLS13-CID-PRE-MIGRATION\n", client_rx_cid, sn_len=1, with_len=False)
    rec_capp1 = seal_unified_cid(c_app0_sec, 3, 1, 23, b"DTLS13-CID-POST-NAT-MIGRATION\n", server_rx_cid, sn_len=1, with_len=True)
    rec_capp2 = seal_unified_cid(c_app1_sec, 0, 0, 23, b"DTLS13-CID-EPOCH4-KEYUPDATE\n", server_rx_cid, sn_len=2, with_len=False)
    rec_sapp1 = seal_unified_cid(s_app0_sec, 3, 1, 23, b"SRV-DTLS13-CID-POST-NAT-MIGRATION\n", client_rx_cid, sn_len=1, with_len=True)

    c_ip, c_port = "10.0.4.1", 55000
    mig_ip, mig_port = "10.0.8.88", 58888
    s_ip, s_port = "10.0.4.2", 4433
    frames = [
        make_udp_frame(c_ip, s_ip, c_port, s_port, ch_rec),
        make_udp_frame(s_ip, c_ip, s_port, c_port, sh_rec),
        make_udp_frame(s_ip, c_ip, s_port, c_port, rec_shs),
        make_udp_frame(c_ip, s_ip, c_port, s_port, rec_capp0),
        make_udp_frame(s_ip, c_ip, s_port, c_port, rec_sapp0),
        make_udp_frame(mig_ip, s_ip, mig_port, s_port, rec_capp1),
        make_udp_frame(mig_ip, s_ip, mig_port, s_port, rec_capp2),
        make_udp_frame(s_ip, mig_ip, s_port, mig_port, rec_sapp1),
    ]
    write_pcap(os.path.join(out_dir, f"{name}.pcap"), frames)
    with open(os.path.join(out_dir, f"{name}.keys"), "w") as kf:
        cr_hex = cr.hex()
        kf.write(f"CLIENT_HANDSHAKE_TRAFFIC_SECRET {cr_hex} {c_hs_sec.hex()}\n")
        kf.write(f"SERVER_HANDSHAKE_TRAFFIC_SECRET {cr_hex} {s_hs_sec.hex()}\n")
        kf.write(f"CLIENT_TRAFFIC_SECRET_0 {cr_hex} {c_app0_sec.hex()}\n")
        kf.write(f"SERVER_TRAFFIC_SECRET_0 {cr_hex} {s_app0_sec.hex()}\n")


def tamper_udp_dtls_cid(src_pcap: str, dst_pcap: str, dtls13: bool, tamper_cid: bool):
    """Flip 1 bit in either a CID header byte (on a same-4-tuple packet) or a ciphertext
    byte (on a NAT-migrated CID packet) and recompute the UDP checksum."""
    data = bytearray(open(src_pcap, "rb").read())
    off = 24
    candidates = []
    while off + 16 <= len(data):
        _, _, incl_len, _ = struct.unpack_from("<IIII", data, off)
        pkt_start = off + 16
        pkt_end = pkt_start + incl_len
        if pkt_end > len(data):
            break
        if incl_len > 42 + 24:
            payload = data[pkt_start + 42 : pkt_end]
            if dtls13:
                if (payload[0] & 0xF0) == 0x30:
                    candidates.append((pkt_start, pkt_end))
            else:
                if payload[0] == 25:
                    candidates.append((pkt_start, pkt_end))
        off = pkt_end
    if not candidates:
        raise RuntimeError("No DTLS CID record found to tamper")
    pkt_start, pkt_end = candidates[0] if tamper_cid else candidates[-1]
    if tamper_cid:
        # DTLS 1.2 CID starts at UDP payload offset 11; DTLS 1.3 CID starts at offset 1.
        cid_off = 1 if dtls13 else 11
        data[pkt_start + 42 + cid_off] ^= 0x01
    else:
        data[pkt_end - 2] ^= 0x01
    src_ip = bytes(data[pkt_start + 26 : pkt_start + 30])
    dst_ip = bytes(data[pkt_start + 30 : pkt_start + 34])
    udp_seg = bytearray(data[pkt_start + 34 : pkt_end])
    udp_seg[6] = 0
    udp_seg[7] = 0
    pseudo = src_ip + dst_ip + struct.pack("!BBH", 0, 17, len(udp_seg))
    csum = checksum16(pseudo + bytes(udp_seg))
    if csum == 0:
        csum = 0xFFFF
    struct.pack_into("!H", data, pkt_start + 34 + 6, csum)
    with open(dst_pcap, "wb") as handle:
        handle.write(data)


if __name__ == "__main__":
    main()
