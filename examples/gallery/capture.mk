include $(NETWORK)/examples/gallery/connections.mk

# Verify a direct TAP capture in a fresh directory containing the site.
# Pull all completed objects through Network. On cancellation inspect
# only contiguous bytes observed on the wire and require export refusal.
capture:
	@cancelled=0
	stall=image
	case "$$MODE" in
	    preview) cancelled=1;;
	    blocked|duplicate) cancelled=1; stall=refused;;
	    gallery|reordered) ;;
	    *) exit 1;;
	esac
	$(call check_connections,$(RESET_ON_CLOSE))
	hex() { od -An -tx1 -v | tr -d ' \n'; }
	for port in 41910 41911; do
	    first=$$(cat "$$port.syn")
	    count=$$(wc -l <"$$port.paths")
	    cancelled=0
	    if test "$$port" = 41910 && { test "$$MODE" = preview || test "$$MODE" = blocked || test "$$MODE" = duplicate; }; then cancelled=1; fi
	    request=0
	    : >"$$port.expected"
	    while read -r path; do
	        request=$$((request+1))
	        close=-
	        if test "$$request" = "$$count" && test "$$cancelled" = 0; then close=close; fi
	        {
	            printf 'GET %s HTTP/1.1\r\nHost: omega.invalid:18184\r\nAccept-Encoding: identity\r\n' "$$path"
	            if test "$$close" = close; then printf 'Connection: close\r\n'; fi
	            printf '\r\n'
	        } >>"$$port.expected"
	        size=$$(wc -c <"site$$path")
	        echo "$$port|$$request|GET $$path HTTP/1.1|omega.invalid:18184|200|$$size|identity|$$close" >>expected.log
	        if test "$$cancelled" = 0; then
	            inspect --follow "$$first" --object "$$request" >"$$port.body"
	            cmp "$$port.body" "site$$path"
	        fi
	    done <"$$port.paths"
	    if test "$$cancelled" = 0; then
	        inspect --follow "$$first" --raw-a >"$$port.request"
	        cmp "$$port.expected" "$$port.request"
	        inspect --follow "$$first" --raw-b >"$$port.response"
	        received=$$(wc -c <"$$port.response")
	    else
	        status=0
	        inspect --follow "$$first" --object 1 >refusal.body 2>refusal.log || status=$$?
	        test "$$status" = 9 && test ! -s refusal.body || exit 1
	        test "$$(hex <"$$port.expected")" = "$$(cat "$$port.sent")"
	        bytes=$$(cat "$$port.received")
	        document=$$(hex <site/cards/index.html)
	        [[ "$$bytes" = *0d0a0d0a"$$document"* ]]
	        if test "$$MODE" = duplicate; then
	            [[ "$$bytes" = *"$$(printf '\r\nContent-Type: text/html\r\n' | hex)"* ]]
	            [[ "$$bytes" = *"$$(printf '\r\nContent-Type: text/plain\r\n' | hex)"* ]]
	        fi
	        tail=$${bytes#*"$$document"}
	        if test "$$MODE" = preview; then
	            # Exactly one unconsumed 4096-byte receive ring. Linux
	            # can acknowledge a full write to nginx before peer ACKs.
	            test "$${#tail}" = 8192
	            [[ "$$tail" = *0d0a0d0a* ]]
	            prefix=$${tail#*0d0a0d0a}
	            test "$${#prefix}" -gt 4096
	            [[ "$$(hex <site/cards/preview.svg)" = "$$prefix"* ]]
	        else test -z "$$tail"
	        fi
	        received=$$((($${#bytes}-$${#tail})/2))
	    fi
	    echo "$$(wc -c <"$$port.expected") $$received $$cancelled" >>accounts
	done
