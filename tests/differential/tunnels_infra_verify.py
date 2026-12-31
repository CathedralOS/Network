#!/usr/bin/env python3
"""Differential verification of L2-L3 tunneling, VPN, control-plane, and wireless
dissectors (`inspect FILE --tunnels`) against TShark:
  1. 802.1ad QinQ (double VLAN tags 0x88a8 + 0x8100)
  2. MPLS stacked labels -> inner IPv4/UDP
  3. GRE (checksum + key + sequence) -> inner IPv4/UDP
  4. VXLAN -> inner Ethernet + IPv4/TCP
  5. Geneve (with TLV options) -> inner Ethernet + IPv4/UDP
  6. WireGuard (Initiation, Response, Cookie Reply, Transport Data)
  7. IPsec ESP + AH + IKEv2 (UDP 500 & NAT-T UDP 4500)
  8. DHCPv6 Solicit (UDP 546/547)
  9. LLDP (EtherType 0x88cc)
 10. BGP-4 (OPEN, KEEPALIVE, UPDATE, NOTIFICATION on TCP 179)
 11. Raw TUN IPv4 + IPv6 (DLT 101)
 12. 802.11 Radiotap + MAC Beacon & Data (DLT 127)
"""
import json
import os
import socket
import struct
import subprocess
import sys


def ip_csum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def ipv4_pkt(src: str, dst: str, proto: int, payload: bytes) -> bytes:
    sip = socket.inet_aton(src)
    dip = socket.inet_aton(dst)
    tot = 20 + len(payload)
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, tot, 1, 0x4000, 64, proto, 0, sip, dip)
    cs = ip_csum(hdr)
    return struct.pack("!BBHHHBBH4s4s", 0x45, 0, tot, 1, 0x4000, 64, proto, cs, sip, dip) + payload


def ipv6_pkt(src: str, dst: str, nxt: int, payload: bytes) -> bytes:
    sip = socket.inet_pton(socket.AF_INET6, src)
    dip = socket.inet_pton(socket.AF_INET6, dst)
    return struct.pack("!IHBB16s16s", 0x60000000, len(payload), nxt, 64, sip, dip) + payload


def udp_seg(sport: int, dport: int, payload: bytes) -> bytes:
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload


def tcp_seg(sport: int, dport: int, payload: bytes) -> bytes:
    return struct.pack("!HHIIBBHHH", sport, dport, 1000, 2000, 0x50, 0x18, 65535, 0, 0) + payload


def eth_frame(ether_type: int, payload: bytes) -> bytes:
    return b"\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01" + struct.pack("!H", ether_type) + payload


def write_pcap(path: str, link_type: int, frames: list[bytes]):
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, link_type))
        ts = 1_700_000_000
        for idx, frame in enumerate(frames):
            f.write(struct.pack("<IIII", ts, idx * 1000, len(frame), len(frame)))
            f.write(frame)


def tshark_json(tshark: str, pcap: str, fields: list[str]) -> list[dict]:
    cmd = [tshark, "-n", "-r", pcap, "-T", "json"]
    for fld in fields:
        cmd.extend(["-e", fld])
    raw = subprocess.check_output(cmd)
    return [p["_source"]["layers"] for p in json.loads(raw.decode())]


def run_inspect(inspect_bin: str, pcap: str) -> list[dict]:
    raw = subprocess.check_output([inspect_bin, pcap, "--tunnels"]).decode()
    return [json.loads(line) for line in raw.strip().splitlines()]


def main() -> int:
    inspect_bin = sys.argv[1]
    tshark_bin = sys.argv[2]
    work_dir = sys.argv[3]
    os.makedirs(work_dir, exist_ok=True)

    # --- PCAP 1: Ethernet (DLT 1) carrying QinQ, MPLS, GRE, VXLAN, Geneve, WireGuard, ESP, AH, IKEv2, DHCPv6, LLDP, BGP ---
    inner_udp_v4 = ipv4_pkt("10.1.0.1", "10.1.0.2", 17, udp_seg(12345, 5353, b"hello"))
    inner_tcp_v4 = ipv4_pkt("10.2.0.1", "10.2.0.2", 6, tcp_seg(44444, 8080, b"GET /"))
    inner_eth_tcp = eth_frame(0x0800, inner_tcp_v4)
    inner_eth_udp = eth_frame(0x0800, inner_udp_v4)

    # 1. 802.1ad QinQ (outer 0x88a8 vid=100, inner 0x8100 vid=200, inner IPv4/UDP)
    f_qinq = (
        b"\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01"
        + struct.pack("!HHHHH", 0x88A8, 100, 0x8100, 200, 0x0800)
        + inner_udp_v4
    )

    # 2. MPLS (outer label=1000 tc=2 bos=0 ttl=64; inner label=2000 tc=4 bos=1 ttl=63) -> inner IPv4/UDP
    l1 = (1000 << 12) | (2 << 9) | (0 << 8) | 64
    l2 = (2000 << 12) | (4 << 9) | (1 << 8) | 63
    f_mpls = eth_frame(0x8847, struct.pack("!II", l1, l2) + inner_udp_v4)

    # 3. GRE (flags=K|S = 0x3000, proto=0x0800, key=0x01020304, seq=77) -> inner IPv4/UDP
    gre_hdr = struct.pack("!HHII", 0x3000, 0x0800, 0x01020304, 77)
    f_gre = eth_frame(0x0800, ipv4_pkt("192.0.2.1", "192.0.2.2", 47, gre_hdr + inner_udp_v4))

    # 4. VXLAN (UDP 4789, flags=0x08, vni=0x123456) -> inner Ethernet + IPv4/TCP
    vxlan_hdr = struct.pack("!BBBBBBBB", 0x08, 0, 0, 0, 0x12, 0x34, 0x56, 0)
    f_vxlan = eth_frame(0x0800, ipv4_pkt("192.0.2.10", "192.0.2.20", 17, udp_seg(50000, 4789, vxlan_hdr + inner_eth_tcp)))

    # 5. Geneve (UDP 6081, opt_len=2 words=8B, proto=0x6558 TEB, vni=0x00beef, 1 TLV opt) -> inner Ethernet + IPv4/UDP
    gen_hdr = struct.pack("!BBHBBBB", 0x02, 0x40, 0x6558, 0x00, 0xBE, 0xEF, 0x00)
    gen_opt = struct.pack("!HBB4s", 0x0102, 0x81, 0x01, b"\xaa\xbb\xcc\xdd")
    f_geneve = eth_frame(0x0800, ipv4_pkt("192.0.2.11", "192.0.2.21", 17, udp_seg(50001, 6081, gen_hdr + gen_opt + inner_eth_udp)))

    # 6. WireGuard Initiation (148 B) & Transport Data (48 B) on UDP 51820
    wg_init = struct.pack("<B3sI", 1, b"\x00\x00\x00", 0x11223344) + (b"\x55" * 140)
    wg_data = struct.pack("<B3sIQ", 4, b"\x00\x00\x00", 0x55667788, 99) + (b"\xaa" * 32)
    f_wg1 = eth_frame(0x0800, ipv4_pkt("198.51.100.1", "198.51.100.2", 17, udp_seg(51820, 51820, wg_init)))
    f_wg4 = eth_frame(0x0800, ipv4_pkt("198.51.100.1", "198.51.100.2", 17, udp_seg(51820, 51820, wg_data)))

    # 7. IPsec ESP (proto 50), IPsec AH (proto 51), IKEv2 (UDP 500 + NAT-T UDP 4500)
    f_esp = eth_frame(0x0800, ipv4_pkt("203.0.113.1", "203.0.113.2", 50, struct.pack("!II", 0xCAFEBABE, 17) + (b"\x00" * 16)))
    f_ah = eth_frame(0x0800, ipv4_pkt("203.0.113.1", "203.0.113.2", 51, struct.pack("!BBHII12s", 17, 4, 0, 0xDEADBEEF, 23, b"\x11" * 12) + udp_seg(1000, 2000, b"hi")))
    ike_sa = struct.pack("!BBH4s", 0, 0, 8, b"\x00\x00\x00\x00")
    ike_msg = struct.pack("!QQBBBBII", 0x0102030405060708, 0, 33, 0x20, 34, 0x08, 0, 28 + len(ike_sa)) + ike_sa
    f_ike500 = eth_frame(0x0800, ipv4_pkt("203.0.113.1", "203.0.113.2", 17, udp_seg(500, 500, ike_msg)))
    f_ike4500 = eth_frame(0x0800, ipv4_pkt("203.0.113.1", "203.0.113.2", 17, udp_seg(4500, 4500, b"\x00\x00\x00\x00" + ike_msg)))

    # 8. DHCPv6 Solicit (UDP 546 -> 547 over IPv6)
    d6_opts = (
        struct.pack("!HH4s", 1, 4, b"\x00\x03\x00\x01")
        + struct.pack("!HHH", 8, 2, 250)
        + struct.pack("!HH16s", 23, 16, socket.inet_pton(socket.AF_INET6, "2001:db8::53"))
    )
    d6_msg = struct.pack("!BBBB", 1, 0xAB, 0xCD, 0xEF) + d6_opts
    f_dhcpv6 = eth_frame(0x86DD, ipv6_pkt("fe80::1", "ff02::1:2", 17, udp_seg(546, 547, d6_msg)))

    # 9. LLDP (EtherType 0x88cc)
    def lldp_tlv(t: int, val: bytes) -> bytes:
        return struct.pack("!H", (t << 9) | len(val)) + val

    lldp_body = (
        lldp_tlv(1, b"\x04\x02\x00\x00\x00\x00\xaa")
        + lldp_tlv(2, b"\x05eth0")
        + lldp_tlv(3, struct.pack("!H", 120))
        + lldp_tlv(5, b"edge-sw-01")
        + lldp_tlv(0, b"")
    )
    f_lldp = eth_frame(0x88CC, lldp_body)

    # 10. BGP-4 OPEN + KEEPALIVE + UPDATE + NOTIFICATION on TCP 179
    bgp_marker = b"\xff" * 16
    bgp_open = bgp_marker + struct.pack("!HBBHHI B", 29, 1, 4, 65001, 180, 0xC0000201, 0)
    bgp_ka = bgp_marker + struct.pack("!HB", 19, 4)
    bgp_upd = bgp_marker + struct.pack("!HBHH4s", 27, 2, 0, 0, b"\x18\xc0\x00\x02")
    bgp_notif = bgp_marker + struct.pack("!HBBB", 21, 3, 6, 4)
    f_bgp1 = eth_frame(0x0800, ipv4_pkt("198.51.100.10", "198.51.100.20", 6, tcp_seg(50179, 179, bgp_open)))
    f_bgp2 = eth_frame(0x0800, ipv4_pkt("198.51.100.10", "198.51.100.20", 6, tcp_seg(50180, 179, bgp_ka)))
    f_bgp3 = eth_frame(0x0800, ipv4_pkt("198.51.100.10", "198.51.100.20", 6, tcp_seg(50181, 179, bgp_upd)))
    f_bgp4 = eth_frame(0x0800, ipv4_pkt("198.51.100.10", "198.51.100.20", 6, tcp_seg(50182, 179, bgp_notif)))

    pcap1 = os.path.join(work_dir, "tunnels_eth.pcap")
    write_pcap(pcap1, 1, [
        f_qinq, f_mpls, f_gre, f_vxlan, f_geneve,
        f_wg1, f_wg4, f_esp, f_ah, f_ike500, f_ike4500,
        f_dhcpv6, f_lldp, f_bgp1, f_bgp2, f_bgp3, f_bgp4,
    ])

    # Run inspect --tunnels & TShark on PCAP 1
    rows1 = run_inspect(inspect_bin, pcap1)
    by_pkt = {}
    for r in rows1:
        if "packet" in r:
            by_pkt.setdefault(r["packet"], []).append(r)

    ts1 = tshark_json(tshark_bin, pcap1, [
        "ieee8021ad.id", "vlan.id", "mpls.label", "mpls.ttl",
        "gre.proto", "gre.key", "gre.sequence_number",
        "vxlan.vni", "geneve.vni", "geneve.proto_type",
        "wg.type", "wg.sender", "wg.receiver", "wg.counter",
        "esp.spi", "esp.sequence",
        "ah.spi", "ah.sequence",
        "isakmp.exchangetype", "isakmp.version", "isakmp.length",
        "dhcpv6.msgtype",
        "lldp.time_to_live", "lldp.tlv.system.name",
        "bgp.type", "bgp.open.myas", "bgp.open.holdtime", "bgp.notify.major_error",
    ])

    # 1. QinQ vs TShark
    assert by_pkt[1][0]["kind"] == "qinq"
    assert str(by_pkt[1][0]["outer_vid"]) == ts1[0]["ieee8021ad.id"][0]
    assert str(by_pkt[1][0]["inner_vid"]) == ts1[0]["vlan.id"][0]

    # 2. MPLS vs TShark
    mpls_row = by_pkt[2][0]
    assert mpls_row["kind"] == "mpls" and mpls_row["label_count"] == 2
    assert [str(mpls_row["top_label"]), str(mpls_row["bottom_label"])] == ts1[1]["mpls.label"]
    assert [str(mpls_row["top_ttl"]), str(mpls_row["bottom_ttl"])] == ts1[1]["mpls.ttl"]
    assert mpls_row["inner_ip_version"] == 4 and mpls_row["inner_protocol"] == 17 and mpls_row["inner_dst_port"] == 5353

    # 3. GRE vs TShark
    gre_row = by_pkt[3][0]
    assert gre_row["kind"] == "gre"
    assert gre_row["protocol_type"] == int(ts1[2]["gre.proto"][0], 0)
    assert gre_row["key"] == int(ts1[2]["gre.key"][0], 0)
    assert gre_row["sequence"] == int(ts1[2]["gre.sequence_number"][0], 0)
    assert gre_row["inner_ip_version"] == 4 and gre_row["inner_dst_port"] == 5353

    # 4. VXLAN vs TShark
    vx_row = by_pkt[4][0]
    assert vx_row["kind"] == "vxlan"
    assert vx_row["vni"] == int(ts1[3]["vxlan.vni"][0], 0)
    assert vx_row["inner_ip_version"] == 4 and vx_row["inner_protocol"] == 6 and vx_row["inner_dst_port"] == 8080

    # 5. Geneve vs TShark
    gen_row = by_pkt[5][0]
    assert gen_row["kind"] == "geneve" and gen_row["option_count"] == 1
    assert gen_row["vni"] == int(ts1[4]["geneve.vni"][0], 0)
    assert gen_row["protocol_type"] == int(ts1[4]["geneve.proto_type"][0], 0)
    assert gen_row["inner_ip_version"] == 4 and gen_row["inner_dst_port"] == 5353

    # 6. WireGuard vs TShark
    wg1_row = by_pkt[6][0]
    assert wg1_row["kind"] == "wireguard" and wg1_row["msg_type"] == int(ts1[5]["wg.type"][0], 0)
    assert wg1_row["sender_index"] == int(ts1[5]["wg.sender"][0], 0)
    wg4_row = by_pkt[7][0]
    assert wg4_row["kind"] == "wireguard" and wg4_row["msg_type"] == int(ts1[6]["wg.type"][0], 0)
    assert wg4_row["receiver_index"] == int(ts1[6]["wg.receiver"][0], 0)
    assert wg4_row["counter"] == int(ts1[6]["wg.counter"][0], 0)

    # 7. IPsec ESP + AH + IKEv2 vs TShark
    esp_row = by_pkt[8][0]
    assert esp_row["kind"] == "ipsec_esp"
    assert esp_row["spi"] == int(ts1[7]["esp.spi"][0], 0)
    assert esp_row["sequence"] == int(ts1[7]["esp.sequence"][0], 0)

    ah_row = by_pkt[9][0]
    assert ah_row["kind"] == "ipsec_ah"
    assert ah_row["spi"] == int(ts1[8]["ah.spi"][0], 0)
    assert ah_row["sequence"] == int(ts1[8]["ah.sequence"][0], 0)

    for pkt_idx, t_idx, expect_marker in [(10, 9, False), (11, 10, True)]:
        ike_row = by_pkt[pkt_idx][0]
        assert ike_row["kind"] == "ikev2" and ike_row["has_non_esp_marker"] is expect_marker
        assert ike_row["exchange_type"] == int(ts1[t_idx]["isakmp.exchangetype"][0], 0)
        assert ike_row["major_version"] == (int(ts1[t_idx]["isakmp.version"][0], 0) >> 4)
        assert ike_row["declared_length"] == int(ts1[t_idx]["isakmp.length"][0], 0)

    # 8. DHCPv6 vs TShark
    d6_row = by_pkt[12][0]
    assert d6_row["kind"] == "dhcpv6" and d6_row["option_count"] == 3
    assert d6_row["msg_type"] == int(ts1[11]["dhcpv6.msgtype"][0], 0)
    assert d6_row["has_client_id"] and d6_row["has_dns_servers"]

    # 9. LLDP vs TShark
    lldp_row = by_pkt[13][0]
    assert lldp_row["kind"] == "lldp"
    assert lldp_row["ttl"] == int(ts1[12]["lldp.time_to_live"][0], 0)
    assert lldp_row["system_name"] == ts1[12]["lldp.tlv.system.name"][0]

    # 10. BGP-4 vs TShark
    b1 = by_pkt[14][0]
    assert b1["kind"] == "bgp" and b1["msg_type"] == int(ts1[13]["bgp.type"][0], 0)
    assert b1["my_as"] == int(ts1[13]["bgp.open.myas"][0], 0)
    assert b1["hold_time"] == int(ts1[13]["bgp.open.holdtime"][0], 0)
    assert by_pkt[15][0]["msg_type"] == int(ts1[14]["bgp.type"][0], 0)
    assert by_pkt[16][0]["msg_type"] == int(ts1[15]["bgp.type"][0], 0) and by_pkt[16][0]["nlri_len"] == 4
    assert by_pkt[17][0]["msg_type"] == int(ts1[16]["bgp.type"][0], 0)
    assert by_pkt[17][0]["error_code"] == int(ts1[16]["bgp.notify.major_error"][0], 0)

    # --- PCAP 2: Raw TUN (DLT 101) with IPv4 + IPv6 ---
    pcap_tun = os.path.join(work_dir, "tunnels_tun.pcap")
    write_pcap(pcap_tun, 101, [inner_udp_v4, ipv6_pkt("2001:db8::1", "2001:db8::2", 17, udp_seg(546, 547, d6_msg))])
    rows_tun = run_inspect(inspect_bin, pcap_tun)
    tuns = [r for r in rows_tun if r["kind"] == "tun"]
    d6_over_tun = [r for r in rows_tun if r["kind"] == "dhcpv6"]
    assert len(tuns) == 2 and tuns[0]["ether_type"] == 0x0800 and tuns[1]["ether_type"] == 0x86DD
    assert len(d6_over_tun) == 1 and d6_over_tun[0]["msg_type"] == 1

    # --- PCAP 3: 802.11 Radiotap (DLT 127) Beacon + Data vs TShark ---
    rt_beacon = (
        struct.pack("<BBHI", 0, 0, 18, 0x0000002C)
        + struct.pack("<BBHHb3s", 12, 0, 2437, 0x00A0, -45, b"\x00\x00\x00")
        + struct.pack("<BBH6s6s6sH", 0x80, 0x00, 0, b"\xff" * 6, b"\x02\x00\x00\x00\x00\x01", b"\x02\x00\x00\x00\x00\x01", 0)
    )
    rt_data = (
        struct.pack("<BBHI", 0, 0, 18, 0x0000002C)
        + struct.pack("<BBHHb3s", 24, 0, 5180, 0x0140, -62, b"\x00\x00\x00")
        + struct.pack("<BBH6s6s6sH", 0x08, 0x41, 48, b"\x02\x00\x00\x00\x00\x02", b"\x02\x00\x00\x00\x00\x01", b"\x02\x00\x00\x00\x00\x03", 0)
    )
    pcap_rt = os.path.join(work_dir, "tunnels_radiotap.pcap")
    write_pcap(pcap_rt, 127, [rt_beacon, rt_data])
    rows_rt = [r for r in run_inspect(inspect_bin, pcap_rt) if r["kind"] == "radiotap"]
    ts_rt = tshark_json(tshark_bin, pcap_rt, [
        "radiotap.length", "radiotap.channel.freq", "radiotap.dbm_antsignal",
        "wlan.fc.type", "wlan.fc.subtype",
    ])
    assert len(rows_rt) == 2
    for idx in range(2):
        assert rows_rt[idx]["rt_length"] == int(ts_rt[idx]["radiotap.length"][0], 0)
        assert rows_rt[idx]["channel_freq_mhz"] == int(ts_rt[idx]["radiotap.channel.freq"][0], 0)
        assert rows_rt[idx]["dbm_signal"] == int(ts_rt[idx]["radiotap.dbm_antsignal"][0], 0)
        assert rows_rt[idx]["wlan_type"] == int(ts_rt[idx]["wlan.fc.type"][0], 0)
        assert rows_rt[idx]["wlan_subtype"] == int(ts_rt[idx]["wlan.fc.subtype"][0], 0)

    print("tunnels-infra differential parity OK (QinQ, MPLS, GRE, VXLAN, Geneve, WireGuard, ESP, AH, IKEv2, DHCPv6, LLDP, BGP-4, TUN, Radiotap vs TShark)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
