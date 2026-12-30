# Run from the repository root on Linux x86-64. No network interface is used.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
OMEGA ?= omega
D := build/segments
S := timeout 10 $(D)/segments
F := tools/capture/selected.pcap
.PHONY: check build

check: build merge-check
	$(MAKE) check-analysis/capture/pcap check-analysis/capture/pcapng
	# Publish complete packets while the producer remains connected.
	dir=$$(mktemp -d $(D)/live.XXXXXX); mkfifo "$$dir/source"; \
	  $(S) split "$$dir" 1 256 3 <"$$dir/source" >"$$dir/out" 2>"$$dir/stats" & reader=$$!; \
	  exec 3>"$$dir/source"; head -c 86 $(F) >&3; \
	  for i in {1..100}; do test -e "$$dir/0001.pcap" && break; sleep 0.02; done; \
	  head -c 86 $(F) | cmp - "$$dir/0001.pcap"; \
	  test "$$(stat -c %a "$$dir/0001.pcap")" = 600; \
	  tail -c +87 $(F) >&3; exec 3>&-; wait $$reader; \
	  cmp $(F) "$$dir/out"; jq -e '.published==3 and .record_bytes==222 and .packets==3' "$$dir/stats"; \
	  $(S) join "$$dir"/*.pcap 2>"$$dir/join" | cmp - $(F); \
	  jq -e '.inputs==3 and .published==0 and .packets==3' "$$dir/join"
	# First two records fill 176 bytes exactly. The final record fits alone.
	dir=$$(mktemp -d $(D)/bytes.XXXXXX); \
	  $(S) split "$$dir" 20 176 2 <$(F) 2>"$$dir/stats" | cmp - $(F); \
	  test "$$(wc -c <"$$dir/0001.pcap")" = 176; \
	  test "$$(wc -c <"$$dir/0002.pcap")" = 94; \
	  $(S) join "$$dir"/*.pcap 2>"$$dir/join" | cmp - $(F)
	# Never replace pending or published files, including symlinks.
	for ext in part pcap; do \
	  dir=$$(mktemp -d $(D)/collision.XXXXXX); printf original >"$$dir/other"; \
	  ln -s other "$$dir/0001.$$ext"; rc=0; \
	  $(S) split "$$dir" 2 256 2 <$(F) >/dev/null 2>"$$dir/stats" || rc=$$?; \
	  test $$rc = 7; test -L "$$dir/0001.$$ext"; printf original | cmp - "$$dir/other"; \
	done
	dir=$$(mktemp -d $(D)/limit.XXXXXX); rc=0; \
	  $(S) split "$$dir" 2 256 1 <$(F) >"$$dir/out" 2>"$$dir/stats" || rc=$$?; \
	  test $$rc = 4; head -c 176 $(F) | cmp - "$$dir/out"; cmp "$$dir/out" "$$dir/0001.pcap"; \
	  test ! -e "$$dir/0002.part"
	dir=$$(mktemp -d $(D)/small.XXXXXX); rc=0; \
	  $(S) split "$$dir" 2 85 3 <$(F) >"$$dir/out" 2>"$$dir/stats" || rc=$$?; \
	  test $$rc = 4; test ! -e "$$dir/0001.part"; test ! -e "$$dir/0001.pcap"
	dir=$$(mktemp -d $(D)/short.XXXXXX); rc=0; \
	  head -c -1 $(F) | $(S) split "$$dir" 4 300 3 >"$$dir/out" 2>"$$dir/stats" || rc=$$?; \
	  test $$rc = 5; head -c 176 $(F) | cmp - "$$dir/0001.pcap"; cmp "$$dir/out" "$$dir/0001.pcap"
	dir=$$(mktemp -d $(D)/io.XXXXXX); rc=0; \
	  $(S) split "$$dir" 2 256 2 <$(F) >/dev/full 2>"$$dir/stats" || rc=$$?; test $$rc = 7; \
	  rc=0; $(S) join $(F) tools/inspect/fixtures/tcp.pcap >"$$dir/out" 2>"$$dir/log" || rc=$$?; \
	  test $$rc = 6; cmp $(F) "$$dir/out"; \
	  rc=0; $(S) join "$$dir/absent" >/dev/null 2>/dev/null || rc=$$?; test $$rc = 3
	dir=$$(mktemp -d $(D)/empty.XXXXXX); \
	  head -c 24 $(F) | $(S) split "$$dir" 1 256 1 >"$$dir/header" 2>"$$dir/stats"; \
	  test ! -e "$$dir/0001.pcap"; $(S) join "$$dir/header" $(F) 2>/dev/null | cmp - $(F)
	# A single oversized record cannot be represented by the bounded window.
	dir=$$(mktemp -d $(D)/window.XXXXXX); \
	  { head -c 16 $(F); printf '\0\0\x10\0\1\0\0\0'; \
	    head -c 8 /dev/zero; printf '\0\0\x10\0\0\0\x10\0'; head -c 1048576 /dev/zero; } >"$$dir/large"; \
	  rc=0; $(S) join "$$dir/large" >"$$dir/out" 2>/dev/null || rc=$$?; test $$rc = 4; \
	  head -c 24 "$$dir/large" | cmp - "$$dir/out"; \
	  rc=0; $(S) join "$$dir" >/dev/null 2>/dev/null || rc=$$?; test $$rc = 3; \
	  rc=0; $(S) join /dev/null >/dev/null 2>/dev/null || rc=$$?; test $$rc = 5
	for bad in 'join' 'split' 'split . 0 256 1' 'split . 1 39 1' 'split . 1 4294967297 1' 'split . 1 256 4097' 'split . 01 256 1' 'split . 1 256 1 extra'; do \
	  rc=0; $(S) $$bad <$(F) >$(D)/bad 2>/dev/null || rc=$$?; test $$rc = 2; test ! -s $(D)/bad; \
	done

build:
	mkdir -p $(D)
	timeout 120 $(OMEGA) --check --verify tools/segments/build.omg </dev/null
	timeout 120 $(OMEGA) build --build-dir $(D) tools/segments/build.omg </dev/null

FIX := tools/segments/fixtures
MIXED := $(F) $(FIX)/nano.pcap $(FIX)/clocks.pcapng tests/differential/links.pcapng
MERGECAP ?= mergecap
TSHARK ?= tshark
.PHONY: merge-check compare
merge-check: build
	(ulimit -s 6144; $(S) merge $(MIXED)) >$(D)/mixed.pcapng 2>$(D)/mixed.log
	jq -es 'length==10 and .[8]=={"kind":"interface","output":8,"input":3,"section":1,"interface":0} and .[9].inputs==4 and .[9].packets==17' $(D)/mixed.log
	# Normalized recording is stable when read again, including late IDBs.
	$(S) merge $(D)/mixed.pcapng >$(D)/again.pcapng 2>$(D)/again.log
	cmp $(D)/mixed.pcapng $(D)/again.pcapng
	jq -es 'length==10 and all(.[:9][]; .input==1 and .section==0 and .output==.interface) and .[9].inputs==1 and .[9].packets==17' $(D)/again.log
	rc=0; $(S) merge tools/inspect/fixtures/section-selection.pcapng >$(D)/untimed 2>/dev/null || rc=$$?; test $$rc = 8; test ! -s $(D)/untimed
	rc=0; $(S) merge tools/inspect/fixtures/fragments.pcapng >$(D)/unsorted.pcapng 2>$(D)/unsorted.log || rc=$$?; test $$rc = 9
	tail -1 $(D)/unsorted.log | jq -e '.packets==7'
	head -c -1 $(FIX)/clocks.pcapng >$(D)/incomplete
	rc=0; $(S) merge $(D)/incomplete >/dev/null 2>/dev/null || rc=$$?; test $$rc = 5
	rc=0; $(S) merge $(F) >/dev/full 2>/dev/null || rc=$$?; test $$rc = 7
	rc=0; $(S) merge $(F) $(D)/absent >$(D)/missing 2>/dev/null || rc=$$?; test $$rc = 3; test ! -s $(D)/missing
	rc=0; $(S) merge >$(D)/bad 2>/dev/null || rc=$$?; test $$rc = 2
	# Keep same-format interfaces distinct. Both file and IDB budgets are 32.
	args=(); for i in {1..32}; do args+=($(F)); done; \
	  (ulimit -s 6144; $(S) merge "$${args[@]}") >/dev/null 2>$(D)/full.log; \
	  tail -1 $(D)/full.log | jq -e '.inputs==32 and .packets==96'; \
	  rc=0; $(S) merge "$${args[@]}" $(F) >$(D)/too-many 2>/dev/null || rc=$$?; test $$rc = 4; test ! -s $(D)/too-many; \
	  rc=0; $(S) merge "$${args[@]:0:31}" $(FIX)/clocks.pcapng >$(D)/too-many 2>/dev/null || rc=$$?; test $$rc = 4; test ! -s $(D)/too-many
	# Refuse PCAP flags with no lossless representation in this IDB profile.
	{ head -c 23 $(F); printf '\x24'; tail -c +25 $(F); } >$(D)/fcs
	rc=0; $(S) merge $(D)/fcs >$(D)/bad 2>/dev/null || rc=$$?; test $$rc = 6; test ! -s $(D)/bad

compare: merge-check
	timeout 10 $(MERGECAP) -I none -F pcapng -w $(D)/reference.pcapng $(MIXED)
	for name in mixed reference; do \
	  timeout 10 $(TSHARK) -n -r $(D)/$$name.pcapng -T fields -e frame.interface_id -e frame.time_epoch -e frame.len -e frame.cap_len -e frame.encap_type >$(D)/$$name.tsv; \
	  timeout 10 $(TSHARK) -n -r $(D)/$$name.pcapng -x >$(D)/$$name.raw; \
	done
	test "$$(wc -l <$(D)/mixed.tsv)" = 17
	diff -u $(D)/reference.tsv $(D)/mixed.tsv
	cmp $(D)/reference.raw $(D)/mixed.raw
	# A three-way tie is preceded and followed by a one-nanosecond neighbor.
	sed -n '8,12p' $(D)/mixed.tsv | cut -f1,2 | cmp - <(printf '1\t1.000122999\n2\t1.000123000\n1\t1.000123000\n0\t1.000123000\n1\t1.000123001\n')

.PHONY: ring
compare check: ring
ring: build
	# Keep only the last two files. A reader holding the first file still
	# gets a complete record when that name is evicted.
	dir=$$(mktemp -d $(D)/retention.XXXXXX); mkfifo "$$dir/source"; \
	  $(S) ring "$$dir/new" 1 256 2 <"$$dir/source" >"$$dir/out" 2>"$$dir/stats" & reader=$$!; \
	  exec 3>"$$dir/source"; head -c 86 $(F) >&3; \
	  first="$$dir/new/00000000000000000001.pcap"; \
	  for i in {1..100}; do test -e "$$first" && break; sleep 0.02; done; \
	  exec 4<"$$first"; tail -c +87 $(F) >&3; exec 3>&-; wait $$reader; \
	  test ! -e "$$first"; head -c 86 $(F) | cmp - /dev/fd/4; exec 4<&-; \
	  test "$$(stat -c %a "$$dir/new")" = 700; cmp $(F) "$$dir/out"; \
	  jq -e '.published==3 and .evicted==1 and .retained==2 and .packets==3' "$$dir/stats"; \
	  { head -c 24 $(F); tail -c +87 $(F); } >"$$dir/tail"; \
	  $(S) join "$$dir/new"/*.pcap 2>"$$dir/join" | cmp - "$$dir/tail"; \
	  ln -s new "$$dir/link"; for path in new link; do \
	    rc=0; $(S) ring "$$dir/$$path" 1 256 2 <$(F) >"$$dir/failed" 2>/dev/null || rc=$$?; \
	    test $$rc = 3; test ! -s "$$dir/failed"; \
	  done; $(S) join "$$dir/new"/*.pcap 2>/dev/null | cmp - "$$dir/tail"
	# A rejected partial final record never replaces the previous valid one.
	dir=$$(mktemp -d $(D)/truncated.XXXXXX); \
	  head -c 245 $(F) >"$$dir/src"; rc=0; \
	  $(S) ring "$$dir/new" 1 256 1 <"$$dir/src" >"$$dir/out" 2>"$$dir/stats" || rc=$$?; \
	  test $$rc = 5; head -c 176 $(F) | cmp - "$$dir/out"; \
	  { head -c 24 $(F); head -c 176 $(F) | tail -c +87; } | cmp - "$$dir/new/00000000000000000002.pcap"; \
	  tail -1 "$$dir/stats" | jq -e '.published==2 and .evicted==1 and .retained==1'
	# A 12,000-generation recording crosses both the split limit and 9999.
	dir=$$(mktemp -d $(D)/long.XXXXXX); tail -c +25 $(F) >"$$dir/records"; \
	  { head -c 24 $(F); for i in {1..4000}; do echo "$$dir/records"; done | xargs cat; } >"$$dir/src"; \
	  timeout 60 $(D)/segments ring "$$dir/new" 1 256 3 <"$$dir/src" >"$$dir/out" 2>"$$dir/stats"; \
	  cmp "$$dir/src" "$$dir/out"; test "$$(find "$$dir/new" -type f | wc -l)" = 3; \
	  test -e "$$dir/new/00000000000000012000.pcap"; \
	  jq -e '.published==12000 and .evicted==11997 and .retained==3' "$$dir/stats"; \
	  $(S) join "$$dir/new"/*.pcap 2>/dev/null | cmp - $(F)
include tools/segments/calibration.mk
