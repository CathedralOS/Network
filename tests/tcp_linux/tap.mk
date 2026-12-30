# Expand inside a fresh network namespace. Reject inherited links and
# routes before starting the station. Keep the TAP alive until capture
# has drained. The caller supplies a fixed or validated station mode.
# Under --pid --kill-child the optional second argument enables Bash timing.
define isolated_tap
	set -euo pipefail
	cd "$$evidence"
	namespace=$$(readlink /proc/self/ns/net)
	test -n "$$namespace" && test -n "$$parent" && test "$$namespace" != "$$parent" || exit 1
	links=$$(ip -o link show | awk '{print $$2}')
	routes=$$(ip -4 route show)
	routes6=$$(ip -6 route show)
	test "$$links" = lo:
	test -z "$$routes" && test -z "$$routes6" || exit 1
	ip link set lo up
	case "$$family" in
	    4) mode=--$(1); address=192.0.2.2/24; bind=192.0.2.2;;
	    6) mode=--$(1)6; address=2001:db8:1::2/64; bind='[2001:db8:1::2]';;
	    *) exit 1;;
	esac
	if test "$(2)" = timed; then
	    TIMEFORMAT='station wall_s %R user_s %U system_s %S'
	    {
	        status=0
	        time "$$binary" "$$mode" </dev/null >station.log 2>&1 || status=$$?
	        printf 'Station exit %s\n' "$$status" >>station.log
	        exit "$$status"
	    } 2>station.time &
	else
	    "$$binary" "$$mode" </dev/null >station.log 2>&1 &
	fi
	station=$$!
	cleanup() {
	    jobs -pr >tasks.log
	    while read -r child; do kill "$$child" 2>/dev/null || true; done <tasks.log
	    wait || true
	    tail -n10 station.log
	}
	trap cleanup EXIT
	until ip link show omega-lab >/dev/null 2>&1; do kill -0 "$$station"; sleep .01; done
	ip link set dev omega-lab addrgenmode none
	ip link set dev omega-lab address 02:00:00:00:00:02 up
	if test "$$family" = 4; then
	    ip -4 addr add "$$address" dev omega-lab
	else
	    ip -6 addr add "$$address" dev omega-lab nodad
	fi
	isolated() {
	    local devices routes routes6
	    devices=$$(ip -o link show | awk '{print $$2}')
	    routes=$$(ip -4 route show)
	    routes6=$$(ip -6 route show)
	    test "$$devices" = $$'lo:\nomega-lab:'
	    if test "$$family" = 4; then
	        test -z "$$routes6"
	        [[ "$$routes" = "192.0.2.0/24 dev omega-lab proto kernel scope link src 192.0.2.2"* && "$$routes" != *$$'\n'* ]]
	    else
	        test -z "$$routes"
	        [[ "$$routes6" = "2001:db8:1::/64 dev omega-lab proto kernel"* && "$$routes6" != *$$'\n'* ]]
	    fi
	}
	isolated
	LD_LIBRARY_PATH="$${DUMP_LIB:-}" "$$DUMPCAP" -q -c $(if $(3),$(3),256) -i omega-lab -s 1514 -F pcap -w $(1).pcap </dev/null >dump.log 2>&1 &
	capture=$$!
	until test -s dump.log && grep -q '^File:' dump.log; do kill -0 "$$capture"; sleep .02; done
endef
