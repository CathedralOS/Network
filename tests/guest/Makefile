# Reproduce an actual capture without access to host interfaces.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
OMEGA ?= omega
QEMU ?= qemu-system-x86_64
KERNEL ?=
BUSYBOX ?= /usr/bin/busybox
D := build/guest
.PHONY: check
check:
	test -r "$(KERNEL)" && test -x "$(BUSYBOX)"
	$(MAKE) -f tools/capture/Makefile build
	$(MAKE) -f tools/segments/Makefile build
	timeout 120 $(OMEGA) build --build-dir $(D)/reader tools/inspect/build.omg </dev/null
	@root=$$(mktemp -d "$$PWD/$(D)/root.XXXXXX"); \
	  mkdir -p "$$root"/{bin,proc,sys,dev,tmp,lib64,lib/x86_64-linux-gnu}; \
	  cp "$(BUSYBOX)" "$$root/bin/busybox"; \
	  cp build/capture/capture build/segments/segments $(D)/reader/inspect "$$root/bin/"; \
	  cp -L /lib64/ld-linux-x86-64.so.2 "$$root/lib64/"; \
	  ldd "$$root/bin/capture" | awk '$$2=="=>" && $$3 ~ /^\// {print $$3}' | xargs -I{} cp -L {} "$$root/lib/x86_64-linux-gnu/"; \
	  cp tests/guest/init "$$root/init"; chmod +x "$$root/init"; \
	  (cd "$$root"; find . -print | bin/busybox cpio -o -H newc | gzip -1) >$(D)/test.cpio.gz
	timeout 60 "$(QEMU)" -nodefaults -no-reboot -display none -serial stdio -nic none -m 256M -cpu max -accel tcg \
	  -kernel "$(KERNEL)" -initrd $(D)/test.cpio.gz -append 'console=ttyS0 panic=1 quiet loglevel=3' </dev/null >$(D)/serial.log 2>&1
	tr -d '\r' <$(D)/serial.log >$(D)/guest.log
	grep -qx 'reader=0' $(D)/guest.log
	for task in splitter inspector joiner identical; do grep -qx "$$task=0" $(D)/guest.log; done
	grep -F '"timed_out":true' $(D)/guest.log | jq -e '.written >= 5 and .received > 0 and .dropped == 0 and .interface_dropped == 0 and .stop=="deadline" and .idle_polls>0 and .failed_packets==0'
	grep -F '"published":' $(D)/guest.log | jq -es 'length==2 and .[0].published>=3 and .[0].published==.[1].inputs and .[0].packets==.[1].packets and .[0].record_bytes==.[1].record_bytes'
	grep -F '"kind":"conversation"' $(D)/guest.log | jq -e '.b.port == 58322 and .a.payload == 11 and .b.payload == 11'
	sed -n '/^STARTPCAP$$/,/^ENDPCAP$$/{ /^STARTPCAP$$/d; /^ENDPCAP$$/d; p; }' $(D)/guest.log | base64 -d >$(D)/live.pcap
	timeout 10 tshark -n -r $(D)/live.pcap -T fields -e tcp.payload | sed '/^$$/d;s/://g' >$(D)/payloads
	printf '6c6f63616c2d746573740a\n6c6f63616c2d746573740a\n' | cmp - $(D)/payloads
	timeout 10 $(D)/reader/inspect $(D)/live.pcap --follow 1 --hex >$(D)/follow.jsonl
	jq -es '[.[] | select(.kind=="span") | .hex] == ["6c6f63616c2d746573740a","6c6f63616c2d746573740a"]' $(D)/follow.jsonl
