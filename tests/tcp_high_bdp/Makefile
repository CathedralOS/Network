# Live Linux kernel TCP interop, RFC 7323/3168/6675 verification, and High-BDP
# throughput benchmark for `stack/endpoints/tcp_window/scalable.omg` over an
# isolated Linux veth pair (zero /dev/net/tun dependency; works in unprivileged
# user+net namespaces locally and in CI Docker with NET_ADMIN+NET_RAW).
#
# Run from the repository root:
#   make -f tests/tcp_high_bdp/Makefile check
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
OMEGA ?= omega
TSHARK ?= tshark
D := build/tcp_high_bdp
BIN := $(D)/tcp_high_bdp

.PHONY: check
check:
	mkdir -p $(D)
	timeout 120 $(OMEGA) --check --verify tests/tcp_high_bdp/build.omg </dev/null
	timeout 120 $(OMEGA) build --build-dir $(D) tests/tcp_high_bdp/build.omg </dev/null
	rm -f $(D)/sack_up.pcap $(D)/sack_down.pcap $(D)/metrics.log

	runner="unshare --user --map-root-user --net"
	if [ "$$(id -u)" = "0" ]; then runner=""; fi
	timeout 120 $$runner bash -eu -o pipefail -c '
	  ulimit -s 6144
	  ip link set lo up
	  ip link add v-omg address 02:00:00:00:00:11 type veth peer name v-lin address 02:00:00:00:00:22
	  ip link set dev v-omg addrgenmode none
	  ip link set dev v-lin addrgenmode none
	  ip link set dev v-omg mtu 1500 up
	  ip link set dev v-lin mtu 1500 up
	  ip -4 addr add 192.0.2.2/24 dev v-lin
	  # Disable RX/TX/TSO/GSO/GRO offload on both veth ends via SIOCETHTOOL so wire checksums & 1500B frames are real on veth.
	  python3 tests/tcp_high_bdp/peer.py disable-offload v-lin
	  python3 tests/tcp_high_bdp/peer.py disable-offload v-omg
	  # Enable Linux kernel ECN passive+active negotiation in isolated netns when writable.
	  sysctl -q -w net.ipv4.tcp_ecn=1 2>/dev/null || true
	  sysctl -q -w net.core.rmem_max=8388608 2>/dev/null || true
	  sysctl -q -w net.core.wmem_max=8388608 2>/dev/null || true
	  ifindex=$$(ip -o link show v-omg | cut -d: -f1)

	  run_case() {
	    local name="$$1" peer_mode="$$2" omg_mode="$$3" algo="$$4" port="$$5" ring_kib="$$6" bytes="$$7" drop="$$8" pcap="$$9"
	    local peer_log="$(D)/peer_$${name}.log"
	    local cap_log="$(D)/cap_$${name}.log"
	    local cap_pid=""
	    rm -f "$$peer_log" "$$cap_log"
	    if [ -n "$$pcap" ]; then
	      rm -f "$$pcap"
	      python3 tests/tcp_high_bdp/peer.py capture v-lin "$$port" "$$pcap" </dev/null >"$$cap_log" 2>&1 &
	      cap_pid=$$!
	      for _ in $$(seq 1 40); do
	        grep -q "^CAP_READY " "$$cap_log" && break
	        kill -0 "$$cap_pid"
	        sleep 0.05
	      done
	    fi
	    python3 tests/tcp_high_bdp/peer.py "$$peer_mode" 192.0.2.2 "$$port" "$$bytes" >"$$peer_log" 2>&1 &
	    local peer_pid=$$!
	    for _ in $$(seq 1 40); do
	      grep -q "^READY " "$$peer_log" && break
	      kill -0 "$$peer_pid"
	      sleep 0.05
	    done
	    local out
	    out=$$(timeout 30 $(BIN) "$$ifindex" "$$omg_mode" "$$algo" "$$port" "$$ring_kib" "$$bytes" "$$drop" </dev/null)
	    echo "[$$name] $$out" | tee -a $(D)/metrics.log
	    wait "$$peer_pid"
	    cat "$$peer_log"
	    if [ -n "$$cap_pid" ]; then
	      sleep 0.15
	      kill -INT "$$cap_pid" 2>/dev/null || true
	      wait "$$cap_pid" 2>/dev/null || true
	    fi
	  }

	  # 1. 16 MiB High-BDP Upload: CUBIC + 1 MiB ring (wscale=5) + ECN + SACK
	  run_case cubic_up_16m    sink   upload   cubic   19101 1024 16777216 0 ""
	  # 2. 16 MiB High-BDP Upload: BBR pacing + 1 MiB ring (wscale=5)
	  run_case bbr_up_16m      sink   upload   bbr     19102 1024 16777216 0 ""
	  # 3. 16 MiB High-BDP Upload: NewReno + 256 KiB caller-sized ring (wscale=3)
	  run_case newreno_up_16m  sink   upload   newreno 19103 256  16777216 0 ""
	  # 4. 16 MiB High-BDP Download: Linux -> Omega 1 MiB ring (wscale=5, window > 65535)
	  run_case cubic_down_16m  sender download cubic   19104 1024 16777216 0 ""
	  # 5. Live RFC 6675 SACK Upload Loss Recovery (3 dropped segments in flight + TShark PCAP)
	  run_case sack_up_2m      sink   upload   cubic   19105 1024 2097152  1 "$(D)/sack_up.pcap"
	  # 6. Live RFC 2018/6675 SACK Download Loss Recovery (3 dropped Linux segments + TShark PCAP)
	  run_case sack_down_2m    sender download cubic   19106 1024 2097152  1 "$(D)/sack_down.pcap"
	'

	@echo "=== Checking negotiated High-BDP features in metrics ==="
	grep -q '\[cubic_up_16m\] OK mode=upload algo=cubic ring_kib=1024 bytes=16777216 .* wscale_rx=5 .* ecn=1 sack=1' $(D)/metrics.log
	grep -q '\[bbr_up_16m\] OK mode=upload algo=bbr ring_kib=1024 bytes=16777216 .* wscale_rx=5 .* ecn=1 sack=1' $(D)/metrics.log
	grep -q '\[newreno_up_16m\] OK mode=upload algo=newreno ring_kib=256 bytes=16777216 .* wscale_rx=3 .* ecn=1 sack=1' $(D)/metrics.log
	grep -q '\[cubic_down_16m\] OK mode=download algo=cubic ring_kib=1024 bytes=16777216 .* wscale_rx=5 .* ecn=1 sack=1' $(D)/metrics.log
	grep -q '\[sack_up_2m\] OK mode=upload algo=cubic ring_kib=1024 bytes=2097152 .* tx_retx=3 dropped=3 ' $(D)/metrics.log
	grep -q '\[sack_down_2m\] OK mode=download algo=cubic ring_kib=1024 bytes=2097152 .* dropped=3 ' $(D)/metrics.log

	@echo "=== TShark differential verification of live RFC 7323 + RFC 3168 + RFC 6675 PCAPs ==="
	# Upload SACK PCAP: verify wscale=5, SACK-Permitted, scaled window > 65535, ECN ECT(0) on data,
	# real Linux SACK blocks for our 3 dropped segments, and 0 bad IPv4/TCP checksums!
	$(TSHARK) -r $(D)/sack_up.pcap -o ip.check_checksum:TRUE -o tcp.check_checksum:TRUE -T fields \
	  -e ip.src -e ip.checksum.status -e tcp.checksum.status -e tcp.flags.syn -e tcp.flags.ece -e tcp.flags.cwr \
	  -e ip.dsfield.ecn -e tcp.options.wscale.shift -e tcp.options.sack_perm -e tcp.window_size -e tcp.options.sack_le \
	  -e frame.number -e ip.len -e frame.len -e ip.checksum -e tcp.checksum -e tcp.flags.str -e tcp.len \
	  >$(D)/tshark_up.tsv
	awk -F'\t' '$$2 != 1 || $$3 != 1 { print "BAD_UP_CSUM:", $$0 > "/dev/stderr"; bad++ } END { print "up_bad_csum=" bad+0; if (bad+0 != 0) exit 1 }' $(D)/tshark_up.tsv
	awk -F'\t' '$$1 == "192.0.2.1" && $$4 == "True" && $$5 == "True" && $$6 == "True" && $$8 == "5" && $$9 != "" { ok++ } END { print "up_syn_ecn_ws5_sack=" ok+0; if (ok+0 < 1) exit 1 }' $(D)/tshark_up.tsv
	awk -F'\t' '$$1 == "192.0.2.1" && $$7 == "2" { ect++ } END { print "up_ect0_segs=" ect+0; if (ect+0 < 100) exit 1 }' $(D)/tshark_up.tsv
	awk -F'\t' '$$1 == "192.0.2.2" && $$11 != "" { sack++ } END { print "up_linux_sack_acks=" sack+0; if (sack+0 < 1) exit 1 }' $(D)/tshark_up.tsv
	awk -F'\t' '$$10+0 > 65535 { big++ } END { print "up_scaled_win_gt64k=" big+0; if (big+0 < 10) exit 1 }' $(D)/tshark_up.tsv

	# Download SACK PCAP: verify Omega advertises scaled window > 65535, emits real SACK blocks
	# on dropped Linux segments, and 0 bad IPv4/TCP checksums!
	$(TSHARK) -r $(D)/sack_down.pcap -o ip.check_checksum:TRUE -o tcp.check_checksum:TRUE -T fields \
	  -e ip.src -e ip.checksum.status -e tcp.checksum.status -e tcp.window_size -e tcp.options.sack_le -e tcp.options.sack_re \
	  -e frame.number -e ip.len -e frame.len -e ip.checksum -e tcp.checksum -e tcp.flags.str -e tcp.len \
	  >$(D)/tshark_down.tsv
	awk -F'\t' '$$2 != 1 || $$3 != 1 { print "BAD_DOWN_CSUM:", $$0 > "/dev/stderr"; bad++ } END { print "down_bad_csum=" bad+0; if (bad+0 != 0) exit 1 }' $(D)/tshark_down.tsv
	awk -F'\t' '$$1 == "192.0.2.1" && $$4+0 > 65535 { big++ } END { print "down_omega_scaled_win_gt64k=" big+0; if (big+0 < 10) exit 1 }' $(D)/tshark_down.tsv
	awk -F'\t' '$$1 == "192.0.2.1" && $$5 != "" && $$6 != "" { sack++ } END { print "down_omega_sack_acks=" sack+0; if (sack+0 < 1) exit 1 }' $(D)/tshark_down.tsv
	@echo "HIGH-BDP USERSPACE TCP LIVE LINUX KERNEL INTEROP + TSHARK VERIFICATION PASSED!"
