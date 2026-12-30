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
	for family in 4 6;do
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

	done
	LAB
	for version in 4 6; do
	  tshark -n -r "build/device$$version.pcapng" -T fields -e frame.interface_name -e udp.srcport -e udp.dstport -e udp.payload | cmp - <(printf 'recorder\t43124\t43123\t6669727374\nrecorder\t43125\t43123\t7365636f6e64\n')
	done
