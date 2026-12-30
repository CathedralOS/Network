# What guest HTTPS still needs

Keep the [guest profiles](README.md) on isolated cleartext fixtures.
For authenticated HTTPS use the [hosted client](../../hosted/validated_https/).
The guest has no complete path to a verified TLS connection yet.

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
