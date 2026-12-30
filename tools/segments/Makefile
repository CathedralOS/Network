# Run from the repository root on Linux x86-64. No network interface is used.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
OMEGA ?= omega
D := build/segments
S := timeout 10 $(D)/segments
F := tools/capture/selected.pcap
.PHONY: check build

check: build
	$(MAKE) check-capture/pcap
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
