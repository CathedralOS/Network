include $(NETWORK)/examples/gallery/connections.mk

# Count saved HTTP bytes separately from skipped GETs. Charge each
# request and response byte once, regardless of TCP retransmissions.
capture:
	@cancelled=0
	if test "$$MODE" = mismatch; then cancelled=1; fi
	stall=any
	$(check_connections)
	hex() { od -An -tx1 -v | tr -d ' \n'; }
	printf 'body{color:#224466}\n' >changed.css
	: >expected.log
	: >accounts
	: >counters
	for port in 41910 41911; do
	    first=$$(cat "$$port.syn")
	    partition=1
	    if test "$$port" = 41910; then partition=2; fi
	    abandoned=0
	    if test "$$port" = 41910 && test "$$cancelled" = 1; then abandoned=1; fi
	    if test "$$abandoned" = 1; then
	        status=0
	        inspect --follow "$$first" --object 1 >refusal.body 2>refusal.log || status=$$?
	        test "$$status" = 9 && test ! -s refusal.body || exit 1
	        replies=$$(cat 41910.received)
	    else
	        inspect --follow "$$first" --raw-a >"$$port.request"
	        inspect --follow "$$first" --raw-b >"$$port.response"
	        replies=$$(hex <"$$port.response")
	    fi
	    received=$$(($${#replies}/2))
	    : >"$$port.expected"
	    request=0
	    bodies=0
	    validated=0
	    reused=0
	    bytes=0
	    for pass in 1 2; do
	        while read -r path; do
	            body="site$$path"
	            size=$$(wc -c <"$$body")
	            tag=$$(printf '"6553f100-%x"' "$$size")
	            if [[ "$$path" = *.html ]]; then tag=-; fi
	            sent=-
	            status=200
	            close=-
	            if test "$$pass" = 2 && test "$$tag" != -; then
	                if test "$$path" = /cards/poster.svg; then close=close
	                elif test "$$MODE" = fresh; then reused=$$((reused+1)); continue
	                fi
	                if test "$$MODE" != cold; then
	                    sent="$$tag"
	                    status=304
	                    size=0
	                    body=/dev/null
	                    if test "$$MODE" = changed && test "$$path" = /cards/theme.css; then
	                        status=200
	                        tag='"theme-v2"'
	                        body=changed.css
	                        size=$$(wc -c <"$$body")
	                    elif test "$$abandoned" = 1 && test "$$path" = /cards/1.svg; then tag='"other"'
	                    fi
	                fi
	            fi
	            request=$$((request+1))
	            {
	                printf 'GET %s HTTP/1.1\r\nHost: omega.invalid:18184\r\nAccept-Encoding: identity\r\n' "$$path"
	                if test "$$close" = close; then printf 'Connection: close\r\n'; fi
	                if test "$$sent" != -; then printf 'If-None-Match: %s\r\n' "$$sent"; fi
	                printf '\r\n'
	            } >>"$$port.expected"
	            echo "$$port|$$request|GET $$path HTTP/1.1|omega.invalid:18184|$$status|$$size|identity|$$close|$$sent|$$tag" >>expected.log
	            # Check every observed status, ETag and body even when
	            # cancellation prevents exporting a complete object.
	            [[ "$$replies" = "$$(printf 'HTTP/1.1 %s ' "$$status" | hex)"*0d0a0d0a* ]]
	            header=$${replies%%0d0a0d0a*}0d0a
	            replies=$${replies#*0d0a0d0a}
	            if test "$$tag" != -; then
	                [[ "$$header" = *"$$(printf '\r\nETag: %s\r\n' "$$tag" | hex)"* ]]
	            fi
	            data=$$(hex <"$$body")
	            [[ "$$replies" = "$$data"* ]]
	            replies=$${replies#"$$data"}
	            if test "$$abandoned" = 0; then
	                inspect --follow "$$first" --object "$$request" >"$$port.body"
	                cmp "$$port.body" "$$body"
	            fi
	            if test "$$tag" = '"other"'; then break; fi
	            if test "$$status" = 304; then validated=$$((validated+1))
	            else bodies=$$((bodies+1)); bytes=$$((bytes+size))
	            fi
	        done <"$$port.paths"
	    done
	    test -z "$$replies"
	    if test "$$abandoned" = 1; then test "$$(hex <41910.expected)" = "$$(cat 41910.sent)"
	    else cmp "$$port.request" "$$port.expected"
	    fi
	    echo "$$(wc -c <"$$port.expected") $$received $$abandoned" >>accounts
	    echo "$$partition $$bodies $$validated $$reused $$bytes" >>counters
	done
	awk -F'|' '{bytes+=$$6} END {print NR,bytes}' expected.log >counts
	awk '{bytes+=$$1+$$2} END {print bytes}' accounts >http.bytes
