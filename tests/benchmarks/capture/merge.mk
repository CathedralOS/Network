.PHONY: merge-large
# Stream two 4 GiB inputs. Check both producers, all output packets
# and final boundary crossings. No capture needs to fit on disk.
SEGMENTS ?= build/segments/segments
merge-large: programs
	$(MAKE) -f tools/segments/Makefile build
	@ulimit -s 6144; \
	  directory=$$(mktemp -d build/benchmarks/merge.XXXXXXXX); \
	  trap 'rm -f "$$directory/right"; rmdir "$$directory"' EXIT; \
	  mkfifo "$$directory/right"; \
	  $(GENERATE) N </dev/null >"$$directory/right" & right=$$!; \
	  $(GENERATE) P </dev/null | $(TIME) -f 'merge elapsed=%e rss-kib=%M' timeout 180 $(SEGMENTS) merge --calibrate 0 -3 6 3 /dev/stdin "$$directory/right" | \
	  $(INSPECT) /dev/stdin --tsv frame.interface,frame.time_epoch,frame.captured | \
	  awk 'BEGIN { FS="\t" } \
	    NR==1 { next } \
	    $$1!=NR-1 { exit 1 } \
	    $$1<=65536 { if ($$2!=1 || "t"$$3!="t0.000000001" || $$4!=65504) exit 1; next } \
	    $$1<=131072 { if ($$2!=0 || "t"$$3!="t0.000001000" || $$4!=65520) exit 1; next } \
	    $$1==131073 { if ($$2!=1 || "t"$$3!="t4.294967297" || $$4!=14) exit 1; next } \
	    $$1==131074 { if ($$2!=0 || "t"$$3!="t4294.967297000" || $$4!=14) exit 1; next } \
	    END { if (NR!=131075) exit 1 }'; \
	  wait "$$right"
