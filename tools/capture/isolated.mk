# The capture process and both ends of the cable exist only inside this
# new network namespace. Do not fall back to a device in the parent.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
.PHONY: check
check:
	unshare --user --map-root-user --net bash -eu <<'LAB'
	ip link add sender address 02:00:00:00:dd:01 type veth peer name recorder address 02:00:00:00:dd:02
	ip link set recorder up
	ip link set sender up
	ip addr add 192.0.2.1/24 dev sender
	ip -6 addr add 2001:db8::1/64 dev sender nodad
	ip neigh add 192.0.2.2 lladdr 02:00:00:00:dd:02 dev sender nud permanent
	ip -6 neigh add 2001:db8::2 lladdr 02:00:00:00:dd:02 dev sender nud permanent
	tool=build/capture/capture
	status=0
	timeout 8 "$$tool" --pair sender missing 192.0.2.2 43123 1 1 --pcapng </dev/null >build/unopened 2>build/unopened.log || status=$$?
	test "$$status" = 3
	test ! -s build/unopened
	status=0
	timeout 8 "$$tool" --pair sender recorder 192.0.2.2 43123 1 1 --pcapng </dev/null >/dev/full 2>build/full.log || status=$$?
	test "$$status" = 7
	timeout 8 "$$tool" --pair sender recorder 192.0.2.2 43123 1 1 --pcapng </dev/null >build/quiet.pcapng 2>build/quiet.log
	jq -es 'length==2 and all(.[]; .stop=="deadline" and .written==0 and .idle_polls>0)' build/quiet.log
	for family in 4 6; do
	  target=192.0.2.2; remote=192.0.2.2
	  if test "$$family" = 6; then target=2001:db8::2; remote='[2001:db8::2]'; fi
	  timeout 8 build/capture/capture --interface recorder "$$target" 43123 2 4 --pcapng </dev/null >build/device$$family.pcapng 2>build/device$$family.log &
	  pid=$$!
	  trap 'kill "$$pid" 2>/dev/null || :' EXIT
	  sleep .3
	  printf wrong | socat - "UDP$$family-SENDTO:$$remote:43124,sourceport=43123"
	  printf first | socat - "UDP$$family-SENDTO:$$remote:43123,sourceport=43124"
	  printf second | socat - "UDP$$family-SENDTO:$$remote:43123,sourceport=43125"
	  wait "$$pid"
	  trap - EXIT
	  jq -e '.written==2 and .stop=="packet_limit" and .dropped==0' build/device$$family.log
	  file=build/pair$$family
	  timeout 10 "$$tool" --pair sender recorder "$$target" 43123 4 6 --pcapng </dev/null >"$$file.pcapng" 2>"$$file.log" &
	  pid=$$!
	  trap 'kill "$$pid" 2>/dev/null || :' EXIT
	  for attempt in {1..100}; do test -s "$$file.pcapng" && break; sleep .02; done
	  test -s "$$file.pcapng"
	  printf wrong | socat - "UDP$$family-SENDTO:$$remote:43124,sourceport=43123"
	  printf first | socat - "UDP$$family-SENDTO:$$remote:43123,sourceport=43124"
	  printf second | socat - "UDP$$family-SENDTO:$$remote:43123,sourceport=43125"
	  wait "$$pid"
	  trap - EXIT
	  jq -es 'map(.interface)==[0,1] and all(.[]; .written==2 and .stop=="packet_limit" and .dropped==0)' "$$file.log"
	done
	LAB
	inspect=build/capture/inspect/inspect
	for file in build/quiet build/pair4 build/pair6; do
	  "$$inspect" "$$file.pcapng" --metadata >"$$file.jsonl"
	  jq -es 'length==7 and map(select(.option=="name") | .text)==["sender","recorder"]' "$$file.jsonl"
	  jq -r '[.interface,.received,.dropped,.written] | @tsv' "$$file.log" >"$$file.counts"
	  jq -r 'select(.kind=="interface_statistics") | [.interface,.received,.os_dropped,.delivered] | @tsv' "$$file.jsonl" | cmp - "$$file.counts"
	done
	for version in 4 6; do
	  file=build/pair$$version.pcapng
	  tshark -n -r "$$file" -T fields -e frame.interface_id -e frame.interface_name -e udp.srcport -e udp.dstport -e udp.payload >"$$file.tsv"
	  "$$inspect" "$$file" | jq -r .interface | cmp - <(cut -f1 "$$file.tsv")
	  sort "$$file.tsv" | cmp - <(printf '0\tsender\t43124\t43123\t6669727374\n0\tsender\t43125\t43123\t7365636f6e64\n1\trecorder\t43124\t43123\t6669727374\n1\trecorder\t43125\t43123\t7365636f6e64\n')
	  tshark -n -r "build/device$$version.pcapng" -T fields -e frame.interface_name -e udp.srcport -e udp.dstport -e udp.payload | cmp - <(printf 'recorder\t43124\t43123\t6669727374\nrecorder\t43125\t43123\t7365636f6e64\n')
	done
