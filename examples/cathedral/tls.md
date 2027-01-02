# What guest HTTPS still needs

Keep the [guest profiles](README.md) on isolated cleartext fixtures.
For authenticated HTTPS use the [hosted client](../../hosted/validated_https/).
The guest has no complete path to a verified TLS connection yet.

The [isolated gateway](../resources/gateway/) exercises a fixed HTTPS
request through a separate Linux host service. Linux owns the OpenSSL
provider, time, randomness and replacement CA. A wrong name, wrong
issuer or expired leaf prevents any origin HTTP request. The guest
receives only a cleartext HTTP result. An attacker on the TAP could
replace it. This deployment supplies none of the missing guest grants.

## Check the boundaries first

The [tested guest revision](https://github.com/CathedralOS/Cathedral/tree/cca8bf49a568db15db102940f8e359f5017e2a3a)
and [upstream snapshot](https://github.com/CathedralOS/Cathedral/tree/7298e36820cf19183926083de30a79b0edeaab95)
have the following constraints.

- **Randomness.** The user runtime exposes no cryptographic random
  service. Cathedral's [sodium provider](https://github.com/CathedralOS/Cathedral/blob/7298e36820cf19183926083de30a79b0edeaab95/source/platform/libraries/network/sodium/build.omg)
  imports a Windows DLL. A guest provider needs an approved entropy
  source and a cryptographic generator with a failure signal. Mbed TLS
  supports an external RNG through `MBEDTLS_PSA_CRYPTO_EXTERNAL_RNG`.
  A boot tick, fixed fixture seed or TCP sequence is unsuitable.
- **Certificate time.** The [clock service](https://github.com/CathedralOS/Cathedral/blob/7298e36820cf19183926083de30a79b0edeaab95/source/kernel/core/session/time_resources.omg#L149)
  returns ticks, elapsed time and CPU accounting. The
  [trusted clock design](https://github.com/CathedralOS/Cathedral/blob/7298e36820cf19183926083de30a79b0edeaab95/wiki/design/part_2_components/03_time_and_clocks.md)
  calls for an attested clock with rollback protection. The runtime
  lacks such a grant. TLS needs trustworthy calendar time for
  certificate validity. Keep monotonic deadlines separate.
- **Code and storage.** Cathedral's [TLS adapter](https://github.com/CathedralOS/Cathedral/blob/7298e36820cf19183926083de30a79b0edeaab95/source/platform/services/network/tls/build.omg)
  targets Windows OpenSSL. The guest [linker](https://github.com/CathedralOS/Cathedral/blob/7298e36820cf19183926083de30a79b0edeaab95/tools/packaging/user/linker/main.omg#L763)
  takes fixed object inputs. It has no arbitrary static archive input.
  The [component extractor](https://github.com/CathedralOS/Cathedral/blob/7298e36820cf19183926083de30a79b0edeaab95/tools/packaging/component/elf/elf.omg#L2755)
  requires relocation-free output without BSS. The [user image](https://github.com/CathedralOS/Cathedral/blob/7298e36820cf19183926083de30a79b0edeaab95/tools/packaging/component/elf/elf.omg#L2161)
  permits read-only and executable loads. Existing writable stack and
  private memory grants do not automatically bind a C library's global
  variables to per-task storage.

A candidate port needs a reviewed native interface, private provider
state, bounded allocation and cleanup, authenticated trust anchors and
a way to update those anchors. Preserve certificate path, validity and
hostname checks for the requested origin. Fail closed when a required
input is unavailable. The [broker stream](../../integrations/cathedral/streams/)
can carry bytes in both directions. Its peer grant establishes no
cryptographic identity.

## Static library measurement

The [4.1 LTS branch](https://github.com/Mbed-TLS/mbedtls/blob/mbedtls-4.1.2/BRANCHES.md)
is a candidate for further evaluation. This experiment used the
unmodified [4.1.2 release](https://github.com/Mbed-TLS/mbedtls/releases/tag/mbedtls-4.1.2)
with its default feature configuration on Linux x86-64. It retained
20 client, X.509 and PSA entry points in a relocatable object. The
result has unresolved symbols. No guest loaded it and no TLS session
was attempted.

| GNU size category | Bytes |
| --- | ---: |
| Text and read-only data | 377569 |
| Initialized data | 368 |
| BSS | 10031 |

The retained function sections totalled 284395 bytes. Read-only data
includes ten absolute source paths. Repeating the build under a path
nine bytes longer gave 377659 bytes in the first row and identical
data and BSS sizes.

The [image limits](https://github.com/CathedralOS/Cathedral/blob/7298e36820cf19183926083de30a79b0edeaab95/source/kernel/contracts/executable.omg#L11)
allow 496 image pages and 256 stack pages of 4096 bytes each. Code
size alone looks feasible. The measurement excludes final image
layout, any guest adapter, trust anchors, certificate parsing buffers,
heap and stack. The 29 unresolved symbols include `calloc`, `free`,
`clock_gettime`, `time`, `gmtime_r`, `syscall` and file operations.
TF-PSA-Crypto also retains writable global state. A different feature
configuration would need a separate measurement.

### Reproduce in an empty directory

Use a trusted release archive. This command downloads the pinned source.
The measurement used CMake 3.31.6 and Clang and LLD 19.1.7.

```bash
set -eu
gh release download mbedtls-4.1.2 -R Mbed-TLS/mbedtls -p 'mbedtls-4.1.2.tar.bz2'
echo '392215e5e4846df04e2f4c4516079303bd73edde837d8f3e68fb4d4d7ddf0126  mbedtls-4.1.2.tar.bz2' | sha256sum -c -
tar -xjf mbedtls-4.1.2.tar.bz2
flags='-Oz -ffreestanding -fno-builtin -fno-stack-protector -fno-unwind-tables'
flags="$flags -fno-asynchronous-unwind-tables -fno-pic -fno-pie -mno-avx"
flags="$flags -mno-red-zone -ffunction-sections -fdata-sections"
cmake -S mbedtls-4.1.2 -B out -DCMAKE_C_COMPILER="$(command -v clang)" \
    -DCMAKE_C_FLAGS="$flags" -DCMAKE_EXE_LINKER_FLAGS=-no-pie \
    -DENABLE_TESTING=OFF -DENABLE_PROGRAMS=OFF
cmake --build out --parallel 2
ld.lld -r --gc-sections \
    -u mbedtls_psa_crypto_free -u mbedtls_ssl_close_notify \
    -u mbedtls_ssl_conf_authmode -u mbedtls_ssl_conf_ca_chain \
    -u mbedtls_ssl_config_defaults -u mbedtls_ssl_config_free \
    -u mbedtls_ssl_config_init -u mbedtls_ssl_free \
    -u mbedtls_ssl_get_verify_result -u mbedtls_ssl_handshake \
    -u mbedtls_ssl_init -u mbedtls_ssl_read -u mbedtls_ssl_set_bio \
    -u mbedtls_ssl_set_hostname -u mbedtls_ssl_setup -u mbedtls_ssl_write \
    -u mbedtls_x509_crt_free -u mbedtls_x509_crt_init \
    -u mbedtls_x509_crt_parse_der -u psa_crypto_init \
    -o guest-tls.o out/library/{libmbedtls,libmbedx509,libtfpsacrypto}.a
size guest-tls.o
nm --undefined-only guest-tls.o
```

These flags isolate a size measurement. Deployment would require
separate review of hardening, code layout, validation failures and
peak memory on the actual target.

## What a smaller platform interface still needs

The second build keeps certificate time checks enabled. It uses
ROM tables, disables persistent PSA key storage and file I/O and
requires an [external cryptographic random source](https://github.com/Mbed-TLS/TF-PSA-Crypto/blob/6315e1554bc28fddeb1d8ef7646fc06a5da6aa8e/include/psa/crypto_config.h#L1172).
This is an experimental upstream option. The provider entry remains
unresolved. These are measurements of unlinked objects, with no
replacement clock, RNG or TLS session.

Use the same source, shell and `flags` as above. Use a working directory
without spaces so the CMake command can pass the header path.

```bash
cat > volatile.h <<'CONFIG'
#undef MBEDTLS_FS_IO
#undef MBEDTLS_PSA_CRYPTO_STORAGE_C
#undef MBEDTLS_PSA_ITS_FILE_C
#undef MBEDTLS_PSA_BUILTIN_GET_ENTROPY
#define MBEDTLS_PSA_CRYPTO_EXTERNAL_RNG
#define MBEDTLS_AES_ROM_TABLES
#if !defined(MBEDTLS_HAVE_TIME) || !defined(MBEDTLS_HAVE_TIME_DATE)
#error Certificate time required
#endif
CONFIG
flags="$flags -DTF_PSA_CRYPTO_USER_CONFIG_FILE=\\\"$PWD/volatile.h\\\""
cmake -S mbedtls-4.1.2 -B volatile -DCMAKE_C_COMPILER="$(command -v clang)" \
    -DCMAKE_C_FLAGS="$flags" -DCMAKE_EXE_LINKER_FLAGS=-no-pie \
    -DENABLE_TESTING=OFF -DENABLE_PROGRAMS=OFF
cmake --build volatile --parallel 2
ld.lld -r --gc-sections \
    -u mbedtls_psa_crypto_free -u mbedtls_ssl_close_notify \
    -u mbedtls_ssl_conf_authmode -u mbedtls_ssl_conf_ca_chain \
    -u mbedtls_ssl_config_defaults -u mbedtls_ssl_config_free \
    -u mbedtls_ssl_config_init -u mbedtls_ssl_free \
    -u mbedtls_ssl_get_verify_result -u mbedtls_ssl_handshake \
    -u mbedtls_ssl_init -u mbedtls_ssl_read -u mbedtls_ssl_set_bio \
    -u mbedtls_ssl_set_hostname -u mbedtls_ssl_setup -u mbedtls_ssl_write \
    -u mbedtls_x509_crt_free -u mbedtls_x509_crt_init \
    -u mbedtls_x509_crt_parse_der -u psa_crypto_init \
    -o volatile.o volatile/library/{libmbedtls,libmbedx509,libtfpsacrypto}.a
size guest-tls.o volatile.o
size -A volatile.o | grep -E '^\.(data|bss)'
nm --undefined-only volatile.o
```

| x86-64 object | Text and read-only | Data | BSS | Missing symbols |
| --- | ---: | ---: | ---: | ---: |
| Default | 377569 | 368 | 10031 | 29 |
| Volatile keys, ROM tables and external RNG | 378411 | 360 | 742 | 19 |

Repeating the second build under a path nine bytes longer changed its
text and read-only row to 378501 with identical data, BSS and missing
symbols. The second object still needs **1,102 writable bytes** before allocating
a single TLS session. BSS includes 392 bytes of global state and a
272-byte cipher suite list. Data includes a 360-byte group information
table. The unresolved symbols still include `calloc`, `free`,
`clock_gettime`, `gmtime_r`, `time` and
`mbedtls_psa_external_get_random`. The reduced storage is insufficient
to clear the guest image restrictions.

## Pure-Omega zero-BSS stack measurement

The pure-Omega [`tests/stack_https`](../../tests/stack_https/) suite eliminates
the third boundary (code, relocation-free layout, zero writable `.data`/`.bss`,
and zero C/libc runtime) while keeping all cryptographic entropy and calendar
time explicit caller inputs. Its standalone guest-layout binary
`stack_https_guest` links the full pure (`reaches none`) userspace High-BDP
TCP endpoint (`stack/endpoints/tcp_window/scalable.omg`: Window Scaling, ECN,
RFC 6675 SACK, CUBIC), RFC 8446 TLS 1.3 client and server (`clients/tls13` +
`{crypto_native}` X25519, Ed25519 X.509 CA/SAN/UTC validity, `CertificateVerify`,
`KeyUpdate`, `close_notify`), and HTTP/1.1 client and server into a single
linked Linux x86-64 static ELF executable:

| x86-64 image / object | Text and read-only (`R E`) | Data | BSS | Missing symbols |
| --- | ---: | ---: | ---: | ---: |
| Mbed TLS 4.1.2 (default `.o`) | 377569 | 368 | 10031 | 29 |
| Mbed TLS 4.1.2 (volatile `.o`) | 378411 | 360 | 742 | 19 |
| Pure-Omega `stack_https_guest` (linked static ELF) | 674256 | 0 | 0 | 0 |

`stack_https_guest` occupies `0x0a49d0` bytes (**165** 4096-byte pages vs.
Cathedral's 496-page image limit), **`0x000000` bytes** in its `RW` segment
(zero `.data`, zero `.bss`), zero dynamic dependencies (`ldd`:
`not a dynamic executable`), and executes an end-to-end TCP + TLS 1.3 +
HTTP/1.1 exchange with mid-record TCP segment loss, single-RTT RFC 6675 SACK
repair, ECN `CE -> ECE -> CWR`, and TLS 1.3 `KeyUpdate` under `ulimit -s 3072`.
Reproduce with `make -f tests/stack_https/Makefile check`.

This clears the **code and writable global storage** restriction. The
**Randomness** and **Certificate time** kernel grants below remain required
before a Cathedral guest can establish authenticated TLS to real peers.

## Distinguish an observation from a trusted service

The [SNTP guest](../streams/sntp/) can read a remote server clock
and reject a leap alarm. It has neither signed time sources nor an
independent rollback anchor. A [launch-time clock shift](https://github.com/CathedralOS/Cathedral/blob/7298e36820cf19183926083de30a79b0edeaab95/wiki/spec/execution/components_and_matrices.md#virtual-clock-at-launch)
can also change the origin of local monotonic ticks. A trusted UTC
provider would need measured boot, a durable monotonic anchor,
authenticated multi-source observations and a bound on holdover.
The [boot design](https://github.com/CathedralOS/Cathedral/blob/7298e36820cf19183926083de30a79b0edeaab95/wiki/design/part_5_lifecycle/03_boot_and_trust_chain.md)
specifically treats missing hardware trust as degraded operation.

The [serial token handoff](../streams/sntp/token/) gives a separate
task the existing COM2 lease to receive one public SNTP token from a
Linux helper. Its value appears in the packet capture. The guest
still has no secret random byte service.

For a separate randomness service, the current [device admissions](https://github.com/CathedralOS/Cathedral/blob/7298e36820cf19183926083de30a79b0edeaab95/source/kernel/boot/uefi/runtime/execution/session_spawn.omg#L363)
cover the network aperture, COM2, AC97 and EDU. The [network aperture](https://github.com/CathedralOS/Cathedral/blob/7298e36820cf19183926083de30a79b0edeaab95/source/kernel/boot/uefi/runtime/devices/queue_pair.omg#L13)
requires one exact PCI slot and VirtIO-net identity. Attaching
VirtIO RNG in QEMU alone does not expose a guest device.
A production entropy service needs a separate approved source,
restricted read interface, bounded IPC, reseeding and health policy.
The [Silicon x86 decoder](https://github.com/CathedralOS/Silicon/blob/1c06dbfeeede5580504646879c172616ad508f33/processors/x86/decode.omg#L206)
also rejects RDRAND and RDSEED. Neither a guest timestamp nor a
public network token can satisfy a cryptographic RNG request.

## Before an application can use this provider

1. Define who can request cryptographic random bytes, when that source
   becomes ready and how failure is reported. The current Cathedral
   [UEFI RNG protocol](https://github.com/CathedralOS/Cathedral/blob/7298e36820cf19183926083de30a79b0edeaab95/source/contracts/uefi/raw/machine/machine_protocols.omg#L281),
   [virtio device ID](https://github.com/CathedralOS/Cathedral/blob/7298e36820cf19183926083de30a79b0edeaab95/source/platform/libraries/virtio/common.omg#L20)
   and [CPU feature predicate](https://github.com/CathedralOS/Cathedral/blob/7298e36820cf19183926083de30a79b0edeaab95/source/platform/libraries/x86_64/instruction_observations.omg#L4)
   describe interfaces. The user runtime exposes no service to obtain
   such bytes through them.
2. Require an authenticated wall clock and rollback policy. Reject
   untrusted, unavailable or stale time before accepting certificates.
   Exercise expired and future certificates, unknown issuers, wrong
   hostnames and loss of time authority independently.
3. Account for all native objects and provide private mutable state
   per task. Preserve the loader’s writable and executable separation.
   Check allocation failures, teardown, key erasure and concurrent
   application isolation before carrying application secrets.
