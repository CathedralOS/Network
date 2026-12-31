OMEGA ?= omega

.PHONY: check build stream-soak

build:
	timeout 180 $(OMEGA) --check --verify tests/soak/build.omg </dev/null
	timeout 180 $(OMEGA) build --build-dir build/soak tests/soak/build.omg </dev/null

stream-soak:
	@test -x build/inspect/inspect || timeout 180 $(OMEGA) build --build-dir build/inspect tools/inspect/build.omg </dev/null
	@bash -euo pipefail -c '\
	  fifo=$$(mktemp -u /tmp/soak_inspect.XXXXXX); \
	  mkfifo "$$fifo"; \
	  trap "rm -f \"$$fifo\"" EXIT; \
	  python3 -c "import struct,sys; f=open(sys.argv[1],\"wb\"); f.write(struct.pack(\"<IHHiIII\",0xa1b2c3d4,2,4,0,0,65535,1)); frame=bytes([2,0,0,0,0,1,2,0,0,0,0,2,8,0,69,0,0,74,0,1,64,0,64,17,182,107,192,0,2,53,192,0,2,1,0,53,192,0,0,54,108,146,18,52,129,128,0,1,0,1,0,0,0,0,7,101,120,97,109,112,108,101,4,116,101,115,116,0,0,1,0,1,192,12,0,1,0,1,0,0,1,44,0,4,192,0,2,7]); hdr=struct.pack(\"<IIII\",1700000000,0,len(frame),len(frame)); [f.write(hdr+frame) for _ in range(5000)]; f.close()" "$$fifo" & \
	  writer=$$!; \
	  count=$$(ulimit -s 3072 && timeout 30 build/inspect/inspect "$$fifo" </dev/null | wc -l); \
	  wait "$$writer"; \
	  echo "stream_soak_jsonl_lines $$count"; \
	  test "$$count" -eq 5000 \
	'

check: build stream-soak
	@bash -euo pipefail -c 'ulimit -s 3072 && timeout 60 build/soak/soak_bench </dev/null'
