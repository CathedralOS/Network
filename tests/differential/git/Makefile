# A throwaway repository, upload-pack only and a private loopback.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
.PHONY: live
live:
	$(MAKE) -s -f tools/capture/Makefile build
	mkdir -p build/differential/git
	dir=$$(mktemp -d "$$PWD/build/differential/git/peer.XXXXXXXX")
	timeout 12 unshare --user --map-root-user --net env -i PATH="$$PATH" LD_LIBRARY_PATH="$${LD_LIBRARY_PATH:-}" dir="$$dir" bash -eu <<'LAB'
	ip link set lo up
	export HOME="$$dir/home" GIT_CONFIG_NOSYSTEM=1
	mkdir "$$HOME"
	export GIT_AUTHOR_DATE='2000-01-01T00:00:00Z' GIT_COMMITTER_DATE='2000-01-01T00:00:00Z'
	git init -q -b main "$$dir/project"
	git -C "$$dir/project" -c user.name=Fixture -c user.email=user@example.invalid commit --allow-empty -qm 'Synthetic example'
	git -C "$$dir/project" tag sample
	git clone --bare -q "$$dir/project" "$$dir/fixture.git"
	touch "$$dir/fixture.git/git-daemon-export-ok"
	git daemon --listen=127.0.0.1 --port=19418 --base-path="$$dir" --strict-paths "$$dir/fixture.git" >"$$dir/server.log" 2>&1 &
	peer=$$!
	trap 'kill "$$peer" 2>/dev/null || :' EXIT
	timeout 8 build/capture/capture --loopback 19418 256 4 >"$$dir/peer.pcap" 2>"$$dir/capture.log" &
	recorder=$$!
	sleep .5
	kill -0 "$$peer" "$$recorder"
	export GIT_TRACE_PACKET="$$dir/trace"
	git -c protocol.version=2 ls-remote git://127.0.0.1:19418/fixture.git >"$$dir/refs"
	git -c protocol.version=2 clone --bare -q git://127.0.0.1:19418/fixture.git "$$dir/copied.git"
	git -C "$$dir/copied.git" rev-parse HEAD |cmp - <(git -C "$$dir/project" rev-parse HEAD)
	wait "$$recorder"
	LAB
	jq -es 'length==1 and .[0].dropped==0 and .[0].interface_dropped==0 and .[0].failed_packets==0 and .[0].written>0' "$$dir/capture.log"
	echo "Verified $$dir/peer.pcap"
