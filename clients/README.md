# Client decisions

Start a [DNS transaction](dns/client.omg), supply a send outcome and
return the received bytes or the deadline to that same state. The
[loopback application](../examples/loopback/) shows the host boundary.

For a read-only observation of a peer clock see [SNTP](ntp/).

For sequential GETs on one caller-approved byte stream see
[HTTP/1.1 sessions](http/). For a streaming [HTTP/2 GET](http/http2/) provide
an authenticated connection. For a browser start at [navigation](../hosted/navigation/) to see when
[cookies](cookies/), [private cache](cache/), [HSTS](hsts/) and
[alternate services](alt_svc/) apply. For long-lived sessions see
[MQTT](mqtt/), [EventSource](eventsource/) [WebSocket opening](websocket/)
or [WebSocket over HTTP/2](websocket/http2/).
Check each build for provider dependencies such as [STUN authentication](stun_auth/).
