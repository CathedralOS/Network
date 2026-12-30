# Included by the isolated TAP runner. Use only direct configuration
# directives. No host file, tracking source, command socket or clock
# control. The local reference makes a reproducible stratum-8 peer.
define start_sntp
	case "$$SNTP_CASE" in
	    observed) reference=("local stratum 8");;
	    alarm) reference=();;
	    *) exit 1;;
	esac
	if test "$$IP_VERSION" = 4; then prefix=32; else prefix=128; fi
	LD_LIBRARY_PATH="$${CHRONY_LIB:-$${LD_LIBRARY_PATH:-}}" "$$CHRONYD" -"$$IP_VERSION" -x -u root -d -t 120 \
	    "$${reference[@]}" "allow $$guest_address/$$prefix" "bindaddress $$peer" 'port 123' \
	    'cmdport 0' 'bindcmdaddress /' "pidfile $$PWD/streams/chronyd.pid" "logdir $$PWD/streams" \
	    </dev/null >streams/chronyd.log 2>&1 &
	responder=$$!
	peers+=($$responder)
	for attempt in {1..50}; do
	    kill -0 "$$responder"
	    ss -Hunl 'sport = :123' >streams/listener
	    if grep -Fq "$$endpoint:123" streams/listener; then break; fi
	    sleep .1
	done
	test "$$(wc -l <streams/listener)" = 1
	grep -Fq "$$endpoint:123" streams/listener
	grep -Fq 'Disabled control of system clock' streams/chronyd.log
endef
