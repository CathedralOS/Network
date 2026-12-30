# Live capture in an isolated test machine

This optional integration check never opens a host capture interface. The
guest receives no network adapter, shared filesystem, host sockets or disk.
An initramfs runs three Omega executables, libpcap and a BusyBox loopback
echo peer. Only synthetic TCP traffic on guest port 58322 is in scope.
The PCAP is carried out on the virtual serial console. The test requires
no KVM device or host raw socket permissions.

On Linux x86-64, provide a trusted Debian-compatible kernel with initrd,
serial, packet sockets, BPF and IPv4 built in. Install QEMU, static BusyBox
with cpio support, libpcap, TShark, jq and the usual Omega build tools.
Set KERNEL to the path of the uncompressed package's vmlinuz file and run

```sh
make -f tests/guest/Makefile KERNEL="$KERNEL" BUSYBOX=/usr/bin/busybox
```

The run uses QEMU TCG with the max CPU model. The default emulated CPU
lacked instructions used by the native inspector in local testing.
The Makefile copies the local trusted ELF loader and capture libraries
into a temporary tree under build/guest. Keep generated outputs local.
Run in a clean checkout. QEMU is limited to 60 seconds and 256 MiB.

A Debian Linux 6.12.117 cloud kernel, QEMU 10.0.13, BusyBox 1.37,
libpcap 1.10.5 and TShark 4.4.19 produced one TCP conversation, ten
captured packets, 11 payload bytes each way and zero reported drops.
The receive counter included both directions through the loopback device.
Packet counts and ephemeral ports can vary. The check requires a successful
capture with both payloads, the expected conversation and independent
agreement from TShark and inspect on the returned bytes. The cloud host
itself denied live capture. The successful run used only guest loopback.

The guest runs capture, [segments](../../tools/segments/) and inspect
concurrently over named pipes. A second copy of the input is retained
for verification. Rotation publishes a file every two packets. Joining
the five resulting files reproduced all 882 original PCAP bytes in one
run with the kernel above. Both the guest and the host check the returned
data. The serial console exports only the guest's synthetic capture.
