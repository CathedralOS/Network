# Runnable applications

Run `make loopback` at the repository root for [UDP DNS](loopback/)
and [HTTP over TCP](http/). See [the resolver](resolver/) for a local
server. For a complete link choose the [simulated socket lab](simulation/)
or the [Cathedral guest](cathedral/).

To load a document, stylesheet and SVG through a guest broker, see
[the Chromatic example](chromatic/).
For incremental dispatch, retry timing and Last-Event-ID, see
the [EventSource guest](events/).
To drive two HTTP sockets and observe a fast response before a slow
one times out, see the [concurrent guest](concurrent/).
To run two applications against one device owner and observe how a
stalled reader affects its own TCP window, see the [shared provider](sharing/).
To read and write a byte stream from a guest application without a
device handle, see [the stream client](streams/). To accept incoming
connections on one authorized listener, run [two workers](streams/incoming/).
To preserve UDP message boundaries while resolving two DNS records,
run [the datagram clients](streams/datagrams/).
To send real Cathedral Chat drafts, inspect refusals and compare both
histories, use [Chat and the local relay](streams/chat/).
To send a draft directly between two VMs on a private link,
run [Chat between guests](streams/guests/).
To stop a waiting Chat task during an HTTP download, run
[the two application workers](streams/workers/).
To compare an unauthenticated peer clock with a leap alarm, run
[the SNTP guest](streams/sntp/).
To exchange two QoS 2 messages while a different reader has no
receive credit, see the [MQTT 5 guest](streams/mqtt/).
To fetch one exact resource only after checking its DNS answer, follow
[the service grants](resources/dns/dispatch/) on one guest channel.
To observe a Linux TLS decision from a cleartext guest connection,
run the [fixed origin gateway](resources/gateway/).
To build a separate application ELF for Cathedral's standard userland
tools, see the [standalone HTTP reader](resources/reader/).
To fetch a manifest, stylesheet and SVG over one TCP connection,
see the [HTTP client guest](resources/).
To discover and verify up to 30 linked assets from two documents,
including a paused or cancelled image, see [the Chromatic gallery](gallery/).
To accept Linux clients, revoke a service grant and check delayed traffic
after socket reuse, see the [listening guest](listening/).
