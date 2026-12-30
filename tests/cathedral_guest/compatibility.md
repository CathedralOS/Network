# Cathedral boot compatibility

See [the routed guest client](../../examples/cathedral/) for a successful
UEFI smoke boot and DNS-to-HTTP exchange using the newer 3f243d88 kernel.
The application is staged separately without edits to platform packages.

This records checks of an **unmodified** Cathedral checkout at
[6419011d](https://github.com/CathedralOS/Cathedral/tree/6419011d1614508a527b70a0dffc42686fb342ed).
The [historical UDP](README.md) and [HTTP](../cathedral_http) labs use
a separate checkout. An Ethernet Frame comparison in Network consumes
one type and its helpers. Success there does not establish that the
Cathedral kernel or guest can boot.

## Why changing the compiler pin is insufficient

The unmodified boot path spans two incompatible bundled-library layouts.

- The [kernel manifest](https://github.com/CathedralOS/Cathedral/blob/6419011d1614508a527b70a0dffc42686fb342ed/source/kernel/boot/uefi/build.omg#L133)
  asks for `allocation_bump`, removed in
  [Omega #23786](https://github.com/CathedralOS/Omega/commit/1656c7211a9f1458698d0572de8d211c17423d2b).
  Its direct architecture imports include `task_state.omg` and
  `selectors.omg` using `bool8`, which arrived later in the
  [Boolean width migration](https://github.com/CathedralOS/Omega/commit/1d12f8f29fadb82c63d39835c1f07aee28188739).
- [Omega #23833](https://github.com/CathedralOS/Omega/commit/d06efb30dca05dcf687413964caf0cb3477965dd)
  introduced `system/time/time_host.omg` required by
  `tools/boot/harness/main.omg:1`. The same commit moved
  `system/calling.omg` required by `source/platform/libraries/user-runtime/kernel.omg:4`
  and `system/targets/uefi_x86_64/handoff_session.omg` required by the
  kernel. The runtime's manifest aliases the bundled system package to
  `std`.

An upstream compiler and its matching library cannot provide both sides of
these moves in the checked mainline history. Local QEMU, firmware and
network settings cannot repair source registration. Mixing library
revisions or substituting an older kernel would change the exercise.

## Reproduce

Use a disposable Linux x86-64 checkout with Git, Cargo, Rustup and GNU
timeout. Supply a matching compiler and source library per revision.
From the Cathedral root, with a full Omega clone in `$OMEGA_SRC`, run

```bash
git switch --detach 6419011d1614508a527b70a0dffc42686fb342ed
git -C "$OMEGA_SRC" merge-base --is-ancestor 1656c7211a9 d06efb30dca
git -C "$OMEGA_SRC" merge-base --is-ancestor 1656c7211a9 1d12f8f29fa
git -C "$OMEGA_SRC" show --name-status --format= d06efb30dca |
    grep -E 'system/(calling.omg|targets/uefi_x86_64/handoff_session.omg|time_host.omg)'

check_revision() {
    git -C "$OMEGA_SRC" switch --detach "$1" || return 1
    (cd "$OMEGA_SRC" && cargo build --release --locked -j2 -p omega) || return 1
    export OMEGA_LIBRARY_ROOT="$OMEGA_SRC/source/library"
    for entry in tools/boot/harness:linux_x86_64 \
        source/kernel/boot/uefi:uefi_x86_64 \
        source/distribution/lab/network/native:linux_x86_64; do
        result=0
        timeout 300 "$OMEGA_SRC/target/release/omega" --check \
            --target "${entry#*:}" "${entry%:*}/build.omg" </dev/null || result=$?
        printf '%s %s exit=%s\n' "$1" "$entry" "$result"
    done
}
check_revision 51901d1fca688d49231d63aeb6822bba05cc6d7d
check_revision f0013bcf0f448dc27469388f2e19a03a9339d98b
check_revision b74e4359739bf9552b03f121240c735c51a1c224
```

| Omega | Boot harness | Kernel | Network lab |
| --- | --- | --- | --- |
| 51901d1f | Missing `system/time/time_host.omg` | PIC `asm machine` rejected in `source/kernel/arch/board/pc/timer/pic.omg:55` | Checked 114 files |
| f0013bcf and b74e4359 | Terminal match rejected in `tools/boot/harness/main.omg:31` | Missing `allocation_bump` | Missing `{std}/calling.omg` |

The [current migration notes](https://github.com/CathedralOS/Cathedral/blob/6419011d1614508a527b70a0dffc42686fb342ed/TASKS_RUST.md#current-omega-migration)
report narrower checks with Omega `f4935e5f8379a25ac85a0ce4865bb6d97e7358b9`.
With its matching development build the kernel and network lab still hit
the missing allocator and calling module. The separate
[handoff draft](https://github.com/CathedralOS/Cathedral/pull/1134) at
`404c1dcf87d76092108659657842be07900c62ec` hits missing
`memory/extent.omg` in `source/kernel/boot/uefi/main.omg:19` with f4935e5f.
It hits a rejected transition arm block in `firmware/loaded_image/discovery.omg:132`
with b74e4359. These observations are specific to those revisions.

Retest after the kernel, user runtime and harness share one supported
Omega revision. Require an unmodified network-test boot and serial
milestones before qualifying any live guest exercise. The physical
firmware-return fixture stops before the kernel handoff.

## Positive control on Cathedral 9594cd9f

On [9594cd9f](https://github.com/CathedralOS/Cathedral/tree/9594cd9f30395574b0c4a4ab8cbbe67e22373b6e)
the **unmodified firmware-arrival application** compiled, booted with
QEMU 10.0.13 and returned the expected `EFI_NOT_READY`. Both Cathedral
host harnesses passed their own self-tests. The same arrival check passed
on 6419011d. Use the matching **release** build of Omega f4935e5f.
Its development build panicked on integer subtraction during compilation
of these fixtures. The release build required no compiler patch.

Use the same disposable Linux setup as above, with user and network
namespaces enabled. Set `QEMU`, `OVMF` and `LLVM_BIN` to absolute paths
to qemu-system-x86_64, a combined x86-64 OVMF.fd and the LLVM 19 bin
directory. Use an absolute `OMEGA_SRC`. Run from the Cathedral root.

```bash
set -eu
git switch --detach 9594cd9f30395574b0c4a4ab8cbbe67e22373b6e
git -C "$OMEGA_SRC" switch --detach f4935e5f8379a25ac85a0ce4865bb6d97e7358b9
(cd "$OMEGA_SRC" && cargo build --release --locked -j2 -p omega)
export OMEGA_BIN="$OMEGA_SRC/target/release/omega"
export OMEGA_LIBRARY_ROOT="$OMEGA_SRC/source/library"
timeout 600 "$OMEGA_BIN" build --target linux_x86_64 \
    --build-dir build/host/boot-harness-cli tools/hosted/boot/harness-cli/build.omg </dev/null
timeout 600 "$OMEGA_BIN" build --target linux_x86_64 \
    --build-dir build/host/harness tools/boot/harness/build.omg </dev/null
cli=build/host/boot-harness-cli/omega-program
host=build/host/harness/omega-program
timeout 60 "$cli" --self-test
timeout 120 "$host" --self-test
mkdir -p build/boot-harness
timeout 600 unshare --user --map-root-user --net "$cli" --run \
    "$PWD" "$OMEGA_BIN" arrival 30000 "$PWD/build/boot-harness/arrival" \
    "$QEMU" "$OVMF" "$OMEGA_LIBRARY_ROOT" </dev/null
grep -a 'failed to start Boot.*: Not Ready' build/boot-harness/arrival/serial.log
```

The harness stages a 2560-byte `esp/EFI/BOOT/BOOTX64.EFI`, records
`qemu-command.json` in the arrival directory and checks OVMF's serial
report of the EFI return value. The VM uses q35, Haswell, one CPU,
256 MiB and no network. The return happens before ExitBootServices.
This confirms that the compiler, firmware entry, QEMU and verifier work
together. It exercises no guest NIC or userspace code.

To reproduce the remaining blocker with the same environment, run the
actual kernel and network checks below. Each currently exits 1.

```bash
timeout 180 unshare --user --map-root-user --net "$host" --boot \
    "$PWD" "$OMEGA_BIN" linux_x86_64 network-test 60000 256 \
    "$QEMU" "$OVMF" "$OMEGA_LIBRARY_ROOT" "$LLVM_BIN" </dev/null || echo "network-test exit=$?"
timeout 300 "$OMEGA_BIN" --check --target linux_x86_64 \
    source/distribution/lab/network/native/build.omg </dev/null || echo "lab exit=$?"
```

The network harness built its host tools, then `omega-kernel` failed
at step 1 (`--emit-psi`) on missing `allocation_bump`, before QEMU.
The lab check independently failed at the runtime's `{std}/calling.omg`
import. The same two dependencies were missing on b74e4359.
