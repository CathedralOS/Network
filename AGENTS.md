# Working on Network

Use Omega for library, tools, and tests. Keep wire code and state machines
independent of host services. Use bounded buffers, explicit time and typed
outcomes. Separate observation from endpoint policy. Preserve partial evidence
and report unsupported cases and resource limits. No implicit network access.
Use only local fixture peers and synthetic or authorized captures in tests.

Read the nearest package README for scope. Format touched Omega files with
`omega source format <files>`. Run `omega build --compare-tests --build-dir
build/<package> <path>/build.omg` for pure packages and check the reported
native and Psi test counts. Keep independent fixtures and cover refusal paths.
Run hosted examples with a timeout. Record what was actually tested.

## Keep navigation predictable

- Start with the [package map](README.md#package-map) and extend the existing
  owner. Keep shared wire decoding in protocols, observation in analysis,
  endpoint decisions in stack or clients and host services at the edge.
- Follow the [architecture guide](docs/architecture.md) from an incoming event
  through its first decision, one refusal and the test that observes it.
  Prefer an existing owner over a new top-level directory.
- Give a package a clear entry file and a short route from caller to helpers
  in its README. Keep public import paths stable. Group mixed responsibilities
  behind a few meaningful choices. A protocol or test catalog can stay flat.
- Use role names such as `packet_index`, `header_length` and `source_offset`
  instead of anonymous counters, single letters and a generic `index`.
  Preserve public spelling when changing it would break named payloads.
  Number new portable result cases and payload fields using the
  [schema guide](tests/schema/README.md#maintain-a-stable-mapping).
  Never infer a protocol code from a case position. Use an
  Omega domain for a recurring invariant. Keep slice bounds tied to the actual
  bytes and preserve field IDs, ordering, partial results and limits.
- Update imports, links, build recipes and fixture paths together. Keep CLI
  views and fixture data separate. After changing packet evidence, run the
  packet and inspector suites and `make inspect` with local fixtures.

## Hosted requests and sessions

- Keep grant checks visible from the public entry file. Share validation
  across request modes where their rules match. Keep provider declarations
  and callback signatures aligned with the native bindings in build.omg.
- Trace every start through success, partial failure, timeout and cancellation.
  Finish pending callbacks before freeing their queues. Keep cache and cookie
  invalidation visible from the response path. Exercise these paths with the
  isolated local peers in tests/peers.
