# Each full capture needs a seekable temporary file and about 4.1 GiB.
# Verify the output in a pipe, including the new marker at offset 2^32+32768.
.PHONY: acked acked-small
acked: programs
acked: ACKED_MODES = Y Z
acked: PREFIX_BYTES = 4295000064
acked: METRICS = $(TIME) -f 'acked %e s %U user %S system %M KiB'
acked-small: generator
acked-small: ACKED_MODES = y z
acked-small: PREFIX_BYTES = 65536
acked acked-small:
	@ulimit -s 4096; capture=$$(mktemp); trap 'rm -- "$$capture"' EXIT; \
	  for mode in $(ACKED_MODES); do \
	    timeout 400 build/benchmarks/capture/capture_bench "$$mode" </dev/null >"$$capture"; \
	    timeout 400 $(METRICS) build/inspect/inspect "$$capture" --follow 1 --large --acked-a | \
	      cmp - <(head -c $(PREFIX_BYTES) /dev/zero; printf A; head -c 32767 /dev/zero); \
	    timeout 400 build/inspect/inspect "$$capture" --follow 1 --large --acked-b | cmp - <(printf B); \
	  done

# TShark follow buffers payload and prints over 8 GiB of hex text at
# full size. Compare each line and retain only the verdict.
.PHONY: acked-peer acked-peer-small
acked-peer: generator
acked-peer: FOLLOW_MODE = Y
acked-peer: FOLLOW_BLOCKS = 131074
acked-peer: MEASURE = $(TIME) -f 'follow %e s %U user %S system %M KiB'
acked-peer-small: generator
acked-peer-small: FOLLOW_MODE = y
acked-peer-small: FOLLOW_BLOCKS = 3
acked-peer acked-peer-small:
	@ulimit -v 7864320; timeout 600 build/benchmarks/capture/capture_bench $(FOLLOW_MODE) </dev/null | \
	  timeout 600 $(MEASURE) $(TSHARK) -n -r - -q -z follow,tcp,raw,0 | \
	  LC_ALL=C awk -v blocks=$(FOLLOW_BLOCKS) -f tests/benchmarks/capture/acked.awk

# Remove a FIN ACK, a unique data segment, or a SYN. Alter the last
# repeat, then the peer FIN ACK, including a reset in the other direction.
# Without frame 1 the server becomes sender A. Only B lacks its SYN.
.PHONY: acked-refusals
acked-refusals: generator
	$(GENERATE) y </dev/null >build/acked.pcap
	test "$$(wc -c <build/acked.pcap)" = 164649
	@refuse() { \
	  status=0; $(INSPECT) build/acked-mutated --follow 1 --large "$$1" >build/acked-output 2>build/acked-reason || status=$$?; \
	  test "$$status" = 9; test ! -s build/acked-output; \
	}; \
	for packet in 13 7; do \
	  timeout 10 $(EDITCAP) -F pcapng build/acked.pcap build/acked-mutated "$$packet"; \
	  refuse --acked-a; \
	done; \
	timeout 10 $(EDITCAP) -F pcapng build/acked.pcap build/acked-mutated 1; \
	$(INSPECT) build/acked-mutated --follow 1 --large --acked-a | cmp - <(printf B); \
	refuse --acked-b; \
	timeout 10 $(EDITCAP) -F pcapng build/acked.pcap build/acked-mutated 14; \
	refuse --acked-b; \
	change() { \
	  cp build/acked.pcap build/acked-mutated; \
	  printf '%b' "$$2" | dd of=build/acked-mutated bs=1 seek="$$1" conv=notrunc status=none; \
	  refuse --acked-a; \
	}; \
	peer=$$((164649 - 56 - 57 + 16 + 20)); \
	change $$((164649 - 56 - 57 - 56 - 32768)) C; \
	change $$((peer + 11)) '\002'; \
	change $$((peer + 8)) '\200'; \
	change $$((peer + 13)) '\024'
	@for options in '--acked-b extra' '--acked-a --raw-a' '--http2 --acked-a'; do \
	  status=0; $(INSPECT) build/acked.pcap --follow 1 --large $$options >build/acked-output 2>/dev/null || status=$$?; \
	  test "$$status" = 2; test ! -s build/acked-output; \
	done
