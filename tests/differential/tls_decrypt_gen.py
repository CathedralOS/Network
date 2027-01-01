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


if __name__ == "__main__":
    main()
