# Reproducing the two smoltcp listener exchanges

The Omega tests check every outgoing TCP byte against their client vectors
and supply recorded peer segments to the endpoint. This independent check
feeds those same client vectors back into a fresh smoltcp listener and
compares every reply. It also checks the received application data and
the orderly shutdown of the IPv4 exchange.

Run from the repository root on Linux with Rust 2024 edition support.
The optional external peer is isolated from the Omega build and uses a
memory-only IP device. Cargo needs registry access for dependency acquisition
unless the sources are cached. The peer itself opens no sockets.

```sh
set -eu
make check-stack/endpoints/tcp_window
fixture="$PWD/stack/endpoints/tcp_window/tests.omg"
guide="$PWD/stack/endpoints/tcp_window/interop.md"
peer=$(mktemp -d)
mkdir "$peer/src"
awk '/^```rust$/{p=1; next} /^```$/{p=0} p' "$guide" >"$peer/src/main.rs"
cat >"$peer/Cargo.toml" <<'TOML'
[package]
name = "network-fixture"
version = "0.1.0"
edition = "2024"

[dependencies]
smoltcp = { version = "=0.12.0", default-features = false, features = ["std","medium-ip","proto-ipv4","proto-ipv6","socket-tcp"] }
TOML
(
  cd "$peer"
  cargo generate-lockfile
  grep -Fq 'checksum = "dad095989c1533c1c266d9b1e8d70a1329dd3723c3edac6d03bbd67e7bf6f4bb"' Cargo.lock
  cargo fetch --locked
  cargo run --release --offline --locked -- "$fixture"
)
```

The two expected output lines are `test_smoltcp() verified against smoltcp`
and `test_smoltcp_v6() verified against smoltcp`. The pinned peer is
[smoltcp 0.12.0](https://crates.io/crates/smoltcp/0.12.0). Retain the
temporary project's Cargo.lock to repeat with identical transitive
dependencies. The extraction below relies on the named, decimal byte arrays
in the formatted test source. Keep their names in sync when changing a
transcript.

## In-memory listener configuration

```rust
use smoltcp::{
    iface::{Config, Interface, SocketSet},
    phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken},
    socket::tcp,
    time::Instant,
    wire::{
        HardwareAddress, IpAddress, IpCidr, IpProtocol, Ipv4Address, Ipv4Packet, Ipv6Address, Ipv6Packet,
    },
};
#[derive(Default)]
struct Link {
    pending: Option<Vec<u8>>,
    out: Vec<Vec<u8>>,
}
struct In(Vec<u8>);
struct Out<'a>(&'a mut Vec<Vec<u8>>);
impl Device for Link {
    type RxToken<'a> = In;
    type TxToken<'a> = Out<'a>;
    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.medium = Medium::Ip;
        c.max_transmission_unit = 1500;
        c
    }
    fn receive(&mut self, _: Instant) -> Option<(In, Out<'_>)> {
        let data = self.pending.take()?;
        Some((In(data), Out(&mut self.out)))
    }
    fn transmit(&mut self, _: Instant) -> Option<Out<'_>> {
        Some(Out(&mut self.out))
    }
}
impl RxToken for In {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}
impl TxToken for Out<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut data = vec![0; len];
        let result = f(&mut data);
        self.0.push(data);
        result
    }
}
const CLIENT: Ipv6Address = Ipv6Address::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
const SERVER: Ipv6Address = Ipv6Address::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2);

fn wrap(v6: bool, tcp: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0; tcp.len() + if v6 { 40 } else { 20 }];
    if v6 {
        let mut p = Ipv6Packet::new_unchecked(&mut bytes[..]);
        p.set_version(6);
        p.set_payload_len(tcp.len() as u16);
        p.set_hop_limit(64);
        p.set_next_header(IpProtocol::Tcp);
        p.set_src_addr(CLIENT);
        p.set_dst_addr(SERVER);
        p.payload_mut().copy_from_slice(tcp);
    } else {
        let len = bytes.len();
        let mut p = Ipv4Packet::new_unchecked(&mut bytes[..]);
        p.set_version(4);
        p.set_header_len(20);
        p.set_total_len(len as u16);
        p.set_hop_limit(64);
        p.set_next_header(IpProtocol::Tcp);
        p.set_src_addr(Ipv4Address::new(192, 0, 2, 1));
        p.set_dst_addr(Ipv4Address::new(192, 0, 2, 2));
        p.fill_checksum();
        p.payload_mut().copy_from_slice(tcp);
    }
    bytes
}
fn main() {
    let source = std::fs::read_to_string(std::env::args().nth(1).unwrap()).unwrap();
    for v6 in [false, true] {
        let name = if v6 { "test_smoltcp_v6()" } else { "test_smoltcp()" };
        let text = source.split_once(&format!("machine {name}")).unwrap().1;
        let bytes = |label: &str| -> Vec<u8> {
            let raw = text.split_once(&format!("let {label}: [u8;")).unwrap().1;
            raw.split_once("] = [")
                .unwrap()
                .1
                .split(']')
                .next()
                .unwrap()
                .split(',')
                .map(|s| s.trim().parse().unwrap())
                .collect()
        };
        let mut dev = Link::default();
        let mut cfg = Config::new(HardwareAddress::Ip);
        cfg.random_seed = 123;
        let mut iface = Interface::new(cfg, &mut dev, Instant::from_millis(0));
        let cidr = if v6 {
            IpCidr::new(IpAddress::Ipv6(SERVER), 64)
        } else {
            IpCidr::new(IpAddress::v4(192, 0, 2, 2), 24)
        };
        iface.update_ip_addrs(|addrs| addrs.push(cidr).unwrap());
        let mut s = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; 1072]),
            tcp::SocketBuffer::new(vec![0; 4096]),
        );
        s.listen(80).unwrap();
        s.set_ack_delay(None);
        s.set_nagle_enabled(!v6);
        let mut set = SocketSet::new(vec![]);
        let h = set.add(s);
        let mut step = |set: &mut SocketSet, ms: i64, input: &str, tail: &[u8], output: &str| {
            if !input.is_empty() {
                let mut segment = bytes(input);
                segment.extend_from_slice(tail);
                dev.pending = Some(wrap(v6, &segment));
            }
            iface.poll(Instant::from_millis(ms), &mut dev, set);
            assert!(dev.pending.is_none());
            if !output.is_empty() {
                let frame = dev.out.pop().unwrap();
                assert_eq!(
                    &frame[if v6 { 40 } else { 20 }..],
                    bytes(output),
                    "{name} {output}"
                );
            }
            assert!(dev.out.is_empty(), "{name} extra output at {ms}");
        };
        step(&mut set, 0, "syn", &[], "synack");
        step(&mut set, 1, "ack", &[], "");
        if !v6 {
            let mut body = [0; 1073];
            for (i, p) in [0, 535, 536, 1071, 1072].into_iter().enumerate() {
                body[p] = 97 + i as u8;
            }
            step(&mut set, 2, "second", &body[536..1072], "gap");
            step(&mut set, 1002, "first", &body[..536], "full");
            step(&mut set, 3002, "tail", &body[1072..], "full");
            let mut data = [0; 1073];
            assert_eq!(set.get_mut::<tcp::Socket>(h).recv_slice(&mut data).unwrap(), 1072);
            step(&mut set, 3003, "", &[], "reopen");
            step(&mut set, 3004, "tail", &body[1072..], "received");
            assert_eq!(
                set.get_mut::<tcp::Socket>(h)
                    .recv_slice(&mut data[1072..])
                    .unwrap(),
                1
            );
            assert_eq!(data, body);
            step(&mut set, 3005, "fin", &[], "finack");
            set.get_mut::<tcp::Socket>(h).close();
            step(&mut set, 3006, "", &[], "peer_fin");
            step(&mut set, 3007, "last", &[], "");
            assert_eq!(set.get_mut::<tcp::Socket>(h).state(), tcp::State::Closed);
        } else {
            for (t, msg, label) in [
                (2, "a", "first"),
                (3, "bb", "second"),
                (4, "ccc", "third"),
                (5, "dddd", "fourth"),
            ] {
                set.get_mut::<tcp::Socket>(h).send_slice(msg.as_bytes()).unwrap();
                step(&mut set, t, "", &[], label);
            }
            for (t, ack) in [(6, "sack4"), (7, "sack24"), (8, "sack124"), (9, "complete")] {
                step(&mut set, t, ack, &[], "");
            }
            assert_eq!(set.get_mut::<tcp::Socket>(h).send_queue(), 0);
            for (t, msg, reply) in [
                (10, "cd", "gap1"),
                (11, "gh", "gap2"),
                (12, "ij", "gap3"),
                (13, "ab", "partial"),
                (14, "ef", "done"),
            ] {
                step(&mut set, t, msg, &[], reply);
            }
            let mut data = [0; 10];
            assert_eq!(set.get_mut::<tcp::Socket>(h).recv_slice(&mut data).unwrap(), 10);
            assert_eq!(&data, b"abcdefghij");
        }
        println!("{name} verified against smoltcp");
    }
}
```
