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
