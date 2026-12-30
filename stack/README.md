# Operate a link

Start at [socket admission](sockets/service.omg) for a new owner or at
[the driver](sockets/driver.omg) for a frame or timer. [Transport](transport/)
connects [configuration](configuration/), [routing](routing/),
[neighbors](neighbor/) and [path MTU](pmtu/) with the chosen endpoint.
[Reassembly](reassembly/) handles fragments before transport delivery.

Follow [TCP state](endpoints/) into the [simulated links](simulation/) or
the [Linux peer](../tests/tcp_linux/). For deployment see the
[Cathedral integration](../integrations/cathedral/).
