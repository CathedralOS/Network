# MQTT 3.1.1 over TLS

Start at [run](client.omg) and the [loopback application](../../tests/mqtt_tls/main.omg).
The application supplies a numeric broker address, its exact authorized
DNS name, a client identifier, independent topic filters, a monotonic
timeout and two pure callbacks. The [build](../../tests/mqtt_tls/build.omg)
shows the services required on Linux x86-64. No name lookup, plaintext
fallback or automatic retry occurs.

| Event | Decision |
| --- | --- |
| Before contact | The granted and requested names must match. [The clean session](../../clients/mqtt/) checks the client ID and both topic filters. An empty filter disables that direction. A nonempty inbound filter causes one subscription. |
| A TCP flow opens | [TLS](../tls_flow/) authenticates the DNS SAN with system roots or an absolute replacement CA file. Use a dedicated MQTT service. It can select `mqtt` or omit ALPN. |
| The session is ready | `Application.next` fills the supplied buffers for Publish or returns Ping, Wait, Disconnect or Cancel. QoS 0 uses no identifier. For QoS 1 and 2 the client allocates an ID and waits for completion before asking for another command. |
| A publication arrives | `Application.accept` receives the topic, borrowed binary payload and QoS. Copy what must survive the call. Returning false cancels the session before the corresponding acknowledgment. A delivery can precede SUBACK. |
| A command or reply fails | The driver closes the connection and returns an outcome. Previous writes can already have reached the broker. Do not retry blindly. |

Check `Result.outcome`. Completed means the client drained outstanding
exchanges and sent DISCONNECT and a local TLS close alert. The published
count records queued publications. A write can still fail. The received
count records accepted deliveries. The TLS version is available after
the initial authenticated write. A refused outbound topic can follow a
successful connection and subscription.

## Limits and checks

The deadline covers dialing, authentication and all messaging. Use
1–30,000 ms. The session ends before the advertised 120-second keepalive.
Wait needs broker input to resume. Cancel is cooperative between commands.
The driver accepts 1024 command decisions, 1024-byte topic names,
7600-byte outbound payloads and 16 KiB inbound packets. The CONNECT
packet must fit in 512 bytes. The TLS layer bounds wire traffic at
512 KiB per direction. The client supports one pending outbound
operation and one inbound QoS 2 exchange. Authentication fields, durable
sessions, automatic reconnect and MQTT 5 are outside this profile.

Run as an ordinary user with Mosquitto 2, its clients, OpenSSL 3 and a
private IPv4 and IPv6 loopback network.

```sh
make -f tests/mqtt_tls/Makefile
make -f tests/mqtt_tls/Makefile trace
```

The [test](../../tests/mqtt_tls/Makefile) creates fresh keys and a
temporary CA. A second subscriber verifies the QoS and payload for
six deliveries. Retained messages exercise cancellation, a 15,000-byte
payload and refusal of an 18,000-byte payload. The peer log checks
PUBLISH, PINGREQ and DISCONNECT. The optional strace check verifies
the eleven expected socket lifetimes, including wrong SAN, wrong trust,
timeout and cancellation. The mismatched startup grant opens no socket.
