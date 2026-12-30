# Scoped guest fetch service

[entry.omg](entry.omg) is the common entry for the [fixed request](../main.omg)
and the [Chromatic URL consumer](../../chromatic/main.omg). Each native
Build selects the same kernel provider. The [service Build](build.omg)
imports the runtime, driver, broker and shared-page contracts.

| Event | Decision | Next owner |
| --- | --- | --- |
| A task enters `fetch` | [Check the device handle and deadline](entry.omg) | The supervisor has no device. The provider owns device 3. |
| The supervisor opens a conversation | [Send OPEN and validate the reply](client.omg) | [Platform control](https://github.com/CathedralOS/Cathedral/blob/65172782ec4fe021eda8d824b36bb743a72b5d00/source/platform/services/network/ipc/conversation.omg) uses the authenticated [provider binding](broker.omg). |
| A payload page arrives | [Check the active handle, grants and allowed operation](broker.omg) | The [socket pump](pump.omg) drives the authorized request through the [leased interface](interface.omg). |
| A reply or failure arrives | [Validate counts, status and contents](client.omg) | The [supervisor](entry.omg) closes channels, cancels if needed and waits for the child. |

The provider alone chooses operation order and limits. DNS cannot change
the allowed address. A valid request page on a retired flow cannot charge
its successor. The late page and omitted GET are deliberate tests for
this fixture. The [runtime helpers](runtime.omg) convert the guest's 100 Hz
clock and emit serial evidence.

See [the guest recipe](../README.md) for the grant profile, expected
returns, captured traffic, build and deployment limits.
