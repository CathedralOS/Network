# Two guest applications share an MQTT 5 broker

A Cathedral guest connects to a local Mosquitto broker through two
independent TCP sockets. One task stops reading partway through a large
retained publication. The other completes inbound and outbound QoS 2
exchanges with the same packet identifier, probes the broker, removes
its subscription and closes. The first task then abandons its partial
message.

**Use only the isolated TAP lab.** The authenticated channel is between
each guest task and the [device provider](provider.omg). The DNS and
MQTT exchanges use cleartext. There is no credential, broker identity
check, cryptographic entropy or persistent session. The topic checks
belong to the [MQTT client](../../../clients/mqtt/). The provider limits
socket access. It does not parse MQTT or prevent a different application
with a raw stream grant from sending other bytes. The anonymous Linux
broker grants all its clients the same three synthetic topics.

Use [MDNS=1](discovery.md) to require a single link-local lookup before
either stream opens. Linux Avahi answers with the approved broker address
on the first boot and an unauthorized alternative on a second boot.

## Follow one exchange

Start at the [application](client.omg) and the [stream adapter](transfer.omg).
The [three-task launcher](../../cathedral/service/tasks.omg) hands off
two separate channels and reserves the VirtIO device for the provider.
A matching DNS answer precedes the TCP grants. Each socket opens once
to port 1883 on the same approved numeric Linux endpoint. Its tagged
flow is the MQTT session generation.

| Task | Guest port | May subscribe to | May publish to | Stop condition |
| --- | --- | --- | --- | --- |
| `omega-held` | 41940 | `fixture/held` | Nothing | Stop reading after 214 bytes, then expire the outstanding probe |
| `omega-active` | 41941 | `fixture/command` | `fixture/reply` | Complete both exchanges and the TCP shutdown |

1. [Linux](broker.mk) seeds two retained QoS 2 publications and
   starts an independent subscriber for the reply. The blocked
   client reads 22 CONNACK and SUBACK bytes plus 192 PUBLISH bytes.
   The whole publication has a 6144-byte payload. The partial packet
   cannot transfer custody. No PUBREC is sent.
2. The blocked task sends PINGREQ and stops reading. The broker logs
   a PINGRESP. The client cannot consume that response through the
   unfinished publication. Its 4096-byte receive buffer fills. With
   the 536-byte MSS, eight full segments cover the 192 PUBLISH bytes
   consumed plus the bytes still queued. This alignment avoids
   relying on Linux sending a short final segment immediately.
3. The second task starts after 240 guest ticks. It checks that a
   publish to `fixture/other` returns Denied with zero output. It
   publishes a 256-byte binary reply with packet ID 1 while its
   retained 256-byte command is pending. The two directions each
   complete PUBLISH, PUBREC, PUBREL and PUBCOMP for ID 1.
   The client checks all command bytes before sending PUBREC. The
   Linux subscriber checks all reply bytes. This is an in-memory
   exercise without crash recovery.
4. The active client checks PINGRESP, UNSUBACK and the final
   DISCONNECT write, then waits for TCP shutdown. The provider checks
   that all 4096 bytes of the stalled socket are still queued as it
   closes the active one.
5. After 601 ticks the blocked reader checks that the six-second
   MQTT response deadline expired. Closing its stream produces a
   single TCP reset. Both socket accounts must be inactive and the
   broker grants released. All three tasks must finish normally.

## Bounds

Each owner gets one connection, 64 bytes of concurrent send credit
and 65536 bytes per second. The grant ends after 18 seconds or at
the address expiry, whichever comes first. The device loop checks
each channel once per turn. After an idle pass it waits on the live
IPC receivers or the next 100 Hz tick. The NIC still uses polling.

The client reads in at most 32-byte pieces and advances by the
actual accepted length of every write. It keeps partial packets and
any following packet bytes in one fixed buffer. The blocked and
active clients advertise packet limits of 8192 and 512 bytes,
respectively. The application further caps total received bytes at
214 and 512, and total sent bytes at 128 and 512. The provider
requires 55 and 373 sent bytes at closure. Each MQTT session allows
one inbound QoS 2 operation and one outstanding client request.
The active response budget is five seconds. The test covers one
exchange per flow and has no automatic retry or reconnection.

## Run locally

Use the [kernel and inspector setup](../../cathedral/README.md#build-the-kernel)
and [isolated TAP prerequisites](../../sharing/tap.md). Install
Mosquitto, mosquitto-clients, iproute2 and TShark. Set `MOSQUITTO`,
`MQTT_PUB`, `MQTT_SUB` and `MQTT_LIB` if using extracted binaries.
The [launcher](../../sharing/tap.mk) checks for an empty private
namespace and later verifies that only loopback, the TAP and the
expected connected routes exist. Each run gets a fresh anonymous
broker bound to the single TAP address, with no persistence or
public route. The broker runs as the caller mapped to UID 0 inside the
new namespace. It has no host administrator privileges.

```bash
make -f examples/cathedral/Makefile check GUEST=streams MQTT=1 IP_VERSION=6
make -f examples/cathedral/Makefile tap GUEST=streams MQTT=1 IP_VERSION=4
make -f examples/cathedral/Makefile tap GUEST=streams MQTT=1 IP_VERSION=6
```

The [live checks](peer.mk) compare every TCP row and complete MQTT
control with TShark. They also check Mosquitto's log, the subscriber
bytes, the absence of established connections and both applications'
status. Inspect `build/network-guest/streams.log`, `streams.pcap` and
`streams/broker.log` in the printed guest directory.

## Replay without QEMU or a broker

```bash
make inspect
make -f examples/streams/mqtt/peer.mk replay
read -r held zero active broker_acked guest_acked reset <build/guest-mqtt-6.tsv.frames
build/inspect/inspect build/guest-mqtt-6.pcap --follow "$active" --mqtt5 --messages
build/inspect/inspect build/guest-mqtt-6.pcap --decode mqtt5 1883 --tsv tcp.stream,mqtt.client,mqtt.msgtype,mqtt.msgid
build/inspect/inspect build/guest-mqtt-6.pcap --decode mqtt5 1883 --capture-exchanges --where 'tcp.stream=1 && mqtt.msgtype=3' >build/publications.pcap
```

The [TCP checker](windows.awk) verifies the two flows, checksum
status, sequence coverage, exact approved requests and the order of
the zero window, FINs and reset. The [MQTT checker](controls.awk)
requires both directions to complete their QoS 2 sequence. Replay
exports both topics and binary payloads, selects the completed
publication exchanges into `build/guest-mqtt-6.tsv.qos.pcap` and
checks that changed window, reset, prefix, ID, release and QoS
evidence each fail. The held publication intentionally lacks its
tail. A capture cannot prove that the guest accepted, cancelled
or released anything. The live markers supply that evidence.

## Recorded run

The two fixtures were captured from fresh builds of Network
`ac3604223cd91e892d86e1d189f9ddec420fa2a2`, Cathedral `cca8bf49` and
Omega `e1b53fc` using Mosquitto 2.0.21. Each build passed 122 native
and Psi comparisons before boot. These are packet numbers in each
capture. The FIN columns identify the final packet acknowledging
each side's FIN before the held connection resets.

| Family | Held SYN | First zero window | Active SYN | Broker FIN acknowledged | Active FIN acknowledged | Held reset |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| IPv4 | 15 | 41 | 45 | 100 | 101 | 104 |
| IPv6 | 19 | 45 | 48 | 99 | 100 | 104 |
